// Copyright (c) 2026 -      bosonnetwork.io
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

use std::{
    collections::{HashMap, VecDeque, hash_map::Entry as MapEntry},
    future::pending,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use boson_api::{BoxFuture, Id, PeerInfo, Subscription, SubscriptionListener, Value};
use reqwest::{
    Method, Response, StatusCode,
    header::{CONTENT_TYPE, HeaderValue},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::{Instant, sleep_until},
};

use crate::{
    HiggsError, Result,
    codec::{WirePeer, WireValue},
    error::retry_after,
    sse::{Frame, Parser},
    transport::{Transport, expect_status, json_body},
};

const MAX_BACKOFF: Duration = Duration::from_secs(60);
const SILENCE: Duration = Duration::from_secs(90);
const REFUSED_RETRY: Duration = Duration::from_secs(30);
const TARGETS_PER_REQUEST: usize = 32;

/// A value or peer subscription held by the gateway for a Higgs node.
///
/// Dropping the handle releases its registration. Use [Subscription::cancel]
/// to wait for the node to detach the listener.
#[must_use = "keep the handle alive to receive subscription updates"]
pub struct HiggsSubscription {
    key: Key,
    id: u64,
    commands: mpsc::WeakUnboundedSender<Command>,
    state: Arc<SubscriptionState>,
}

impl HiggsSubscription {
    fn request_cancel(&self, done: Option<oneshot::Sender<()>>) {
        if let Some(commands) = self.commands.upgrade() {
            let _ = commands.send(Command::Cancel {
                key: self.key,
                id: self.id,
                done,
            });
        }
    }
}

impl Subscription for HiggsSubscription {
    fn target(&self) -> &Id {
        &self.key.id
    }

    fn subscribed_nodes(&self) -> usize {
        if self.is_cancelled() {
            0
        } else {
            self.state.count.load(Ordering::Relaxed)
        }
    }

    fn is_cancelled(&self) -> bool {
        self.state.cancelled.load(Ordering::Acquire)
    }

    fn cancel(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            if self.is_cancelled() {
                return;
            }
            let (done, completed) = oneshot::channel();
            self.request_cancel(Some(done));
            let _ = completed.await;
        })
    }
}

impl Drop for HiggsSubscription {
    fn drop(&mut self) {
        if !self.state.cancelled.swap(true, Ordering::AcqRel) {
            self.request_cancel(None);
        }
    }
}

#[derive(Default)]
struct SubscriptionState {
    count: AtomicUsize,
    cancelled: AtomicBool,
}

#[derive(Clone)]
pub(crate) struct Subscriptions {
    commands: mpsc::UnboundedSender<Command>,
}

impl Subscriptions {
    pub(crate) fn start(transport: Arc<Transport>, grace: Duration) -> (Self, JoinHandle<()>) {
        let (commands, receiver) = mpsc::unbounded_channel();
        let actor = Actor {
            transport,
            entries: HashMap::new(),
            reader: None,
            connecting: None,
            mutation: None,
            mutations: VecDeque::new(),
            cursor: None,
            reconnect_at: None,
            grace_until: None,
            grace,
            retry: Duration::from_secs(3),
            attempts: 0,
            recreate_attempts: 0,
            may_have_stream: false,
            replaced: false,
        };
        (Self { commands }, tokio::spawn(actor.run(receiver)))
    }

    pub(crate) async fn value(
        &self,
        id: Id,
        known_seq: i32,
        listener: Box<dyn SubscriptionListener<Value>>,
    ) -> Result<HiggsSubscription> {
        self.subscribe(
            Key {
                kind: Kind::Value,
                id,
            },
            known_seq,
            Listener::Value(listener),
        )
        .await
    }

    pub(crate) async fn peer(
        &self,
        id: Id,
        listener: Box<dyn SubscriptionListener<PeerInfo>>,
    ) -> Result<HiggsSubscription> {
        self.subscribe(
            Key {
                kind: Kind::Peer,
                id,
            },
            -1,
            Listener::Peer(listener),
        )
        .await
    }

    async fn subscribe(
        &self,
        key: Key,
        known_seq: i32,
        listener: Listener,
    ) -> Result<HiggsSubscription> {
        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let (ready, first_status) = oneshot::channel();
        let state = Arc::new(SubscriptionState::default());
        let subscription = HiggsSubscription {
            key,
            id,
            commands: self.commands.downgrade(),
            state: state.clone(),
        };
        self.commands
            .send(Command::Subscribe {
                key,
                id,
                subscriber: Subscriber {
                    listener,
                    ready: Some(ready),
                    state,
                    known_seq,
                },
            })
            .map_err(|_| HiggsError::NotRunning)?;
        first_status.await.map_err(|_| HiggsError::NotRunning)??;
        Ok(subscription)
    }

    pub(crate) fn stop(&self) {
        let _ = self.commands.send(Command::Stop);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Value,
    Peer,
}

impl Kind {
    fn path(self) -> &'static str {
        match self {
            Self::Value => "value",
            Self::Peer => "peer",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize, Serialize)]
struct Key {
    kind: Kind,
    id: Id,
}

#[derive(Clone, Copy)]
enum Record<'a> {
    Value(&'a Value),
    Peer(&'a PeerInfo),
}

enum Listener {
    Value(Box<dyn SubscriptionListener<Value>>),
    Peer(Box<dyn SubscriptionListener<PeerInfo>>),
}

struct Subscriber {
    listener: Listener,
    ready: Option<oneshot::Sender<Result<()>>>,
    state: Arc<SubscriptionState>,
    known_seq: i32,
}

impl Subscriber {
    fn status(&mut self, count: usize) {
        self.state.count.store(count, Ordering::Relaxed);
        if let Some(ready) = self.ready.take() {
            let _ = ready.send(Ok(()));
        }
        self.notify(|listener| match listener {
            Listener::Value(listener) => listener.on_status_change(count),
            Listener::Peer(listener) => listener.on_status_change(count),
        });
    }

    fn update(&self, record: Record<'_>) {
        if matches!(record, Record::Value(value) if value.sequence_number() <= self.known_seq) {
            return;
        }
        self.notify(|listener| match (listener, record) {
            (Listener::Value(listener), Record::Value(value)) => listener.on_update(value),
            (Listener::Peer(listener), Record::Peer(peer)) => listener.on_update(peer),
            _ => unreachable!("subscription listener does not match the target kind"),
        });
    }

    fn notify(&self, deliver: impl FnOnce(&Listener)) {
        if self.state.cancelled.load(Ordering::Acquire) {
            return;
        }
        if catch_unwind(AssertUnwindSafe(|| deliver(&self.listener))).is_err() {
            tracing::error!("Higgs subscription listener panicked");
        }
    }
}

impl Drop for Subscriber {
    fn drop(&mut self) {
        self.state.cancelled.store(true, Ordering::Release);
    }
}

#[derive(Default)]
struct Entry {
    subscribers: HashMap<u64, Subscriber>,
    latest_value: Option<Value>,
    latest_peers: HashMap<u64, PeerInfo>,
    count: Option<usize>,
    retry_at: Option<Instant>,
    posted: bool,
}

impl Entry {
    fn status(&mut self, count: usize) {
        for subscriber in self.subscribers.values_mut() {
            subscriber.status(count);
        }
    }

    fn update(&mut self, record: Record<'_>) {
        match record {
            Record::Value(value) => {
                if self
                    .latest_value
                    .as_ref()
                    .is_some_and(|current| current.sequence_number() >= value.sequence_number())
                {
                    return;
                }
                self.latest_value = Some(value.clone());
            }
            Record::Peer(peer) => {
                if self
                    .latest_peers
                    .get(&peer.fingerprint())
                    .is_some_and(|current| current.sequence_number() >= peer.sequence_number())
                {
                    return;
                }
                self.latest_peers.insert(peer.fingerprint(), peer.clone());
            }
        }
        for subscriber in self.subscribers.values() {
            subscriber.update(record);
        }
    }

    fn add(&mut self, id: u64, mut subscriber: Subscriber, connected: bool) {
        if let Some(value) = &self.latest_value {
            subscriber.update(Record::Value(value));
        }
        for peer in self.latest_peers.values() {
            subscriber.update(Record::Peer(peer));
        }
        if let Some(count) = self.count {
            subscriber.status(if connected { count } else { 0 });
        }
        self.subscribers.insert(id, subscriber);
    }

    fn known_seq(&self) -> i32 {
        self.latest_value.as_ref().map_or_else(
            || {
                self.subscribers
                    .values()
                    .map(|subscriber| subscriber.known_seq)
                    .min()
                    .unwrap_or(-1)
            },
            Value::sequence_number,
        )
    }
}

enum Command {
    Subscribe {
        key: Key,
        id: u64,
        subscriber: Subscriber,
    },
    Cancel {
        key: Key,
        id: u64,
        done: Option<oneshot::Sender<()>>,
    },
    Stop,
}

enum Mutation {
    Subscribe { keys: Vec<Key>, recreate: bool },
    Unsubscribe(Key),
    DeleteStream,
}

enum MutationOutcome {
    Subscribed {
        keys: Vec<Key>,
        recreate: bool,
        result: Result<Vec<Registration>>,
    },
    Deleted,
}

struct Reader {
    response: Response,
    parser: Parser,
    deadline: Instant,
}

struct Actor {
    transport: Arc<Transport>,
    entries: HashMap<Key, Entry>,
    reader: Option<Reader>,
    connecting: Option<JoinHandle<Result<Response>>>,
    mutation: Option<JoinHandle<MutationOutcome>>,
    mutations: VecDeque<Mutation>,
    cursor: Option<String>,
    reconnect_at: Option<Instant>,
    grace_until: Option<Instant>,
    grace: Duration,
    retry: Duration,
    attempts: u32,
    recreate_attempts: u32,
    may_have_stream: bool,
    replaced: bool,
}

impl Drop for Actor {
    fn drop(&mut self) {
        self.abort_tasks();
    }
}

impl Actor {
    async fn run(mut self, mut commands: mpsc::UnboundedReceiver<Command>) {
        loop {
            let deadline = [
                self.reconnect_at,
                self.grace_until,
                self.reader.as_ref().map(|reader| reader.deadline),
                self.entries
                    .values()
                    .filter_map(|entry| entry.retry_at)
                    .min(),
            ]
            .into_iter()
            .flatten()
            .min();

            tokio::select! {
                command = commands.recv() => {
                    match command {
                        Some(Command::Subscribe { key, id, subscriber }) => {
                            self.subscribe(key, id, subscriber);
                        }
                        Some(Command::Cancel { key, id, done }) => {
                            let remove_target = self.cancel(key, id);
                            if let Some(done) = done {
                                let _ = done.send(());
                            }
                            if remove_target {
                                self.enqueue(Mutation::Unsubscribe(key));
                            }
                        }
                        Some(Command::Stop) | None => break,
                    }
                }
                connected = join_opt(&mut self.connecting) => {
                    self.connecting = None;
                    self.on_connected(connected);
                }
                outcome = join_opt(&mut self.mutation) => {
                    self.mutation = None;
                    self.on_mutation(outcome);
                }
                frames = Self::read(&mut self.reader) => {
                    match frames {
                        Ok(Some(frames)) => self.frames(frames),
                        Ok(None) => self.disconnected(),
                        Err(error) => {
                            tracing::debug!(%error, "Higgs event stream interrupted");
                            self.disconnected();
                        }
                    }
                }
                () = wait(deadline) => self.tick(),
            }
        }
        drop(commands);
        self.abort_tasks();
        self.entries.clear();
        self.reader = None;
        self.cursor = None;
        if std::mem::take(&mut self.may_have_stream) && !self.replaced {
            delete_path(&self.transport, "subscriptions").await;
        }
    }

    async fn read(reader: &mut Option<Reader>) -> Result<Option<Vec<Frame>>> {
        let Some(reader) = reader else {
            return pending().await;
        };
        let Some(chunk) = reader.response.chunk().await? else {
            return Ok(None);
        };
        reader.deadline = Instant::now() + SILENCE;
        reader.parser.feed(&chunk).map(Some)
    }

    fn abort_connecting(&mut self) {
        if let Some(handle) = self.connecting.take() {
            handle.abort();
        }
    }

    fn abort_tasks(&mut self) {
        self.abort_connecting();
        if let Some(handle) = self.mutation.take() {
            handle.abort();
        }
    }

    fn subscribe(&mut self, key: Key, id: u64, mut subscriber: Subscriber) {
        if self.replaced {
            if let Some(ready) = subscriber.ready.take() {
                let _ = ready.send(Err(HiggsError::StreamReplaced));
            }
            return;
        }
        self.grace_until = None;
        self.mutations
            .retain(|mutation| !matches!(mutation, Mutation::DeleteStream));
        match self.entries.entry(key) {
            MapEntry::Occupied(mut entry) => {
                entry.get_mut().add(id, subscriber, self.reader.is_some());
                if self.mutation.is_none() && self.mutations.is_empty() {
                    self.ensure_reader();
                }
            }
            MapEntry::Vacant(slot) => {
                let entry = slot.insert(Entry::default());
                entry.add(id, subscriber, false);
                self.enqueue_subscribe(vec![key], false);
            }
        }
    }

    fn cancel(&mut self, key: Key, id: u64) -> bool {
        if let MapEntry::Occupied(mut slot) = self.entries.entry(key) {
            slot.get_mut().subscribers.remove(&id);
            if slot.get().subscribers.is_empty() {
                let posted = slot.remove().posted;
                self.defer_empty_cleanup();
                return posted;
            }
        }
        false
    }

    fn defer_empty_cleanup(&mut self) {
        if self.entries.is_empty() {
            self.reconnect_at = None;
            self.abort_connecting();
            self.grace_until = Some(Instant::now() + self.grace);
        }
    }

    fn enqueue_subscribe(&mut self, keys: Vec<Key>, recreate: bool) {
        let chunks: Vec<Vec<Key>> = keys
            .chunks(TARGETS_PER_REQUEST)
            .map(<[Key]>::to_vec)
            .collect();
        let last = chunks.len().saturating_sub(1);
        for (index, chunk) in chunks.into_iter().enumerate() {
            self.mutations.push_back(Mutation::Subscribe {
                keys: chunk,
                recreate: recreate && index == last,
            });
        }
        self.pump_mutations();
    }

    fn enqueue(&mut self, mutation: Mutation) {
        self.mutations.push_back(mutation);
        self.pump_mutations();
    }

    fn pump_mutations(&mut self) {
        while self.mutation.is_none() {
            let Some(next) = self.mutations.pop_front() else {
                return;
            };
            match next {
                Mutation::Subscribe { keys, recreate } => {
                    let mut active = Vec::new();
                    let mut targets = Vec::new();
                    for key in keys {
                        if let Some(entry) = self.entries.get_mut(&key) {
                            entry.posted = true;
                            let mut target = json!(key);
                            if key.kind == Kind::Value {
                                target["knownSequenceNumber"] = json!(entry.known_seq());
                            }
                            active.push(key);
                            targets.push(target);
                        }
                    }
                    if active.is_empty() {
                        if recreate {
                            self.after_recreate();
                        }
                        continue;
                    }
                    let transport = self.transport.clone();
                    let body = json!({ "targets": targets });
                    self.mutation = Some(tokio::spawn(async move {
                        let result = post_batch(&transport, body).await;
                        MutationOutcome::Subscribed {
                            keys: active,
                            recreate,
                            result,
                        }
                    }));
                }
                Mutation::Unsubscribe(key) => {
                    if self.replaced {
                        continue;
                    }
                    let transport = self.transport.clone();
                    let path = format!("subscriptions/{}/{}", key.kind.path(), key.id.to_base58());
                    self.mutation = Some(tokio::spawn(async move {
                        delete_path(&transport, &path).await;
                        MutationOutcome::Deleted
                    }));
                }
                Mutation::DeleteStream => {
                    if !self.entries.is_empty() {
                        continue;
                    }
                    self.reader = None;
                    self.abort_connecting();
                    self.cursor = None;
                    if !std::mem::take(&mut self.may_have_stream) || self.replaced {
                        continue;
                    }
                    let transport = self.transport.clone();
                    self.mutation = Some(tokio::spawn(async move {
                        delete_path(&transport, "subscriptions").await;
                        MutationOutcome::Deleted
                    }));
                }
            }
        }
    }

    fn on_mutation(
        &mut self,
        outcome: std::result::Result<MutationOutcome, tokio::task::JoinError>,
    ) {
        match outcome {
            Ok(MutationOutcome::Subscribed {
                keys,
                recreate,
                result,
            }) => {
                if result.is_ok() || matches!(result, Err(HiggsError::Decode(_))) {
                    self.may_have_stream = true;
                }
                match result {
                    Ok(results) if results.len() == keys.len() => {
                        for (key, registration) in keys.into_iter().zip(results) {
                            if !registration.accepted {
                                self.refused(key, HiggsError::Forbidden(registration.reason));
                            }
                        }
                    }
                    Ok(_) => {
                        for key in keys {
                            self.refused(
                                key,
                                HiggsError::Protocol("subscription result count mismatch"),
                            );
                        }
                    }
                    Err(error) => {
                        for key in keys {
                            self.refused(key, error.clone());
                        }
                    }
                }
                self.pump_mutations();
                if recreate {
                    self.after_recreate();
                } else if self.mutation.is_none() {
                    self.ensure_reader();
                }
            }
            Ok(MutationOutcome::Deleted) => {
                self.pump_mutations();
                if self.mutation.is_none() {
                    self.ensure_reader();
                }
            }
            Err(error) => {
                tracing::error!(%error, "Higgs subscription request task failed");
                self.pump_mutations();
            }
        }
    }

    fn after_recreate(&mut self) {
        if self.entries.is_empty() {
            return;
        }
        if self.recreate_attempts == 0 {
            self.recreate_attempts = 1;
            self.ensure_reader();
        } else {
            self.backoff(Duration::ZERO);
        }
    }

    fn refused(&mut self, key: Key, error: HiggsError) {
        let MapEntry::Occupied(mut slot) = self.entries.entry(key) else {
            return;
        };
        let entry = slot.get_mut();
        entry.subscribers.retain(|_, subscriber| {
            if let Some(ready) = subscriber.ready.take() {
                let _ = ready.send(Err(error.clone()));
                false
            } else {
                subscriber.status(0);
                true
            }
        });
        if entry.subscribers.is_empty() {
            slot.remove();
            self.defer_empty_cleanup();
        } else {
            entry.count = Some(0);
            entry.retry_at = Some(Instant::now() + REFUSED_RETRY);
        }
    }

    fn tick(&mut self) {
        let now = Instant::now();
        if self.grace_until.is_some_and(|deadline| deadline <= now) {
            self.grace_until = None;
            self.enqueue(Mutation::DeleteStream);
        }
        if self
            .reader
            .as_ref()
            .is_some_and(|reader| reader.deadline <= now)
        {
            self.disconnected();
        }
        let retries: Vec<_> = self
            .entries
            .iter_mut()
            .filter_map(|(key, entry)| {
                if entry.retry_at.is_some_and(|deadline| deadline <= now) {
                    entry.retry_at = None;
                    Some(*key)
                } else {
                    None
                }
            })
            .collect();
        if !retries.is_empty() {
            self.enqueue_subscribe(retries, false);
        }
        if self.reconnect_at.is_some_and(|deadline| deadline <= now) {
            self.reconnect_at = None;
            self.connect();
        }
    }

    fn ensure_reader(&mut self) {
        if self.reader.is_none()
            && self.connecting.is_none()
            && self.reconnect_at.is_none()
            && !self.entries.is_empty()
            && !self.replaced
        {
            self.connect();
        }
    }

    fn connect(&mut self) {
        if self.entries.is_empty() || self.connecting.is_some() || self.replaced {
            return;
        }
        let transport = self.transport.clone();
        let cursor = self.cursor.clone();
        self.connecting = Some(tokio::spawn(async move {
            transport.open_events(cursor.as_deref()).await
        }));
    }

    fn on_connected(
        &mut self,
        result: std::result::Result<Result<Response>, tokio::task::JoinError>,
    ) {
        let result = match result {
            Ok(result) => result,
            Err(error) => {
                tracing::error!(%error, "Higgs event stream connect task failed");
                self.backoff(Duration::ZERO);
                return;
            }
        };
        if self.entries.is_empty() || self.replaced {
            return;
        }
        match result {
            Ok(response) if response.status() == StatusCode::OK && is_event_stream(&response) => {
                self.reader = Some(Reader {
                    response,
                    parser: Parser::default(),
                    deadline: Instant::now() + SILENCE,
                });
                self.attempts = 0;
                self.recreate_attempts = 0;
                for entry in self.entries.values_mut() {
                    if let Some(count) = entry.count {
                        entry.status(count);
                    }
                }
            }
            Ok(response) if response.status() == StatusCode::NOT_FOUND => {
                self.cursor = None;
                drop(response);
                for entry in self.entries.values_mut() {
                    entry.count = None;
                }
                let keys: Vec<_> = self.entries.keys().copied().collect();
                self.enqueue_subscribe(keys, true);
            }
            Ok(response) => {
                tracing::debug!(
                    status = %response.status(),
                    "Higgs event stream returned unexpected response"
                );
                self.backoff(retry_after(&response).unwrap_or_default());
            }
            Err(error) => {
                tracing::debug!(%error, "Higgs event stream could not connect");
                self.backoff(Duration::ZERO);
            }
        }
    }

    fn disconnected(&mut self) {
        self.reader = None;
        for entry in self.entries.values_mut() {
            entry.status(0);
        }
        self.backoff(Duration::ZERO);
    }

    fn backoff(&mut self, retry_after: Duration) {
        if self.entries.is_empty() {
            return;
        }
        let backoff = MAX_BACKOFF.min(self.retry * (1 << self.attempts.min(5)));
        let jitter = Duration::from_millis(rand::random_range(0..=backoff.as_millis() as u64 / 4));
        let now = Instant::now();
        self.reconnect_at = now
            .checked_add(backoff.max(retry_after).saturating_add(jitter))
            .or_else(|| Some(now + MAX_BACKOFF));
        self.attempts = self.attempts.saturating_add(1);
    }

    fn frames(&mut self, frames: Vec<Frame>) {
        for frame in frames {
            match frame {
                Frame::Cursor(id) => self.cursor = (!id.is_empty()).then_some(id),
                Frame::Retry(ms) => {
                    self.retry = MAX_BACKOFF.min(Duration::from_millis(ms.max(500)))
                }
                Frame::Event { name, data } => {
                    if let Err(error) = self.event(&name, &data) {
                        tracing::debug!(%error, "Ignoring invalid Higgs subscription event");
                    }
                    if self.reader.is_none() {
                        return;
                    }
                }
            }
        }
    }

    fn event(&mut self, name: &str, data: &str) -> Result<()> {
        match name {
            "status" => {
                let status: Status = serde_json::from_str(data)?;
                if let Some(entry) = self.entries.get_mut(&status.key) {
                    entry.count = Some(status.subscribed_nodes);
                    entry.status(status.subscribed_nodes);
                }
            }
            "update" => {
                let update: Update = serde_json::from_str(data)?;
                if let Some(entry) = self.entries.get_mut(&update.key) {
                    match update.key.kind {
                        Kind::Value => {
                            let WireValue(value) = serde_json::from_value(update.record)?;
                            if value.id() != update.key.id {
                                return Err(HiggsError::Protocol("subscription value ID mismatch"));
                            }
                            entry.update(Record::Value(&value));
                        }
                        Kind::Peer => {
                            let WirePeer(peer) = serde_json::from_value(update.record)?;
                            if peer.id() != &update.key.id {
                                return Err(HiggsError::Protocol("subscription peer ID mismatch"));
                            }
                            entry.update(Record::Peer(&peer));
                        }
                    }
                }
            }
            "refused" => {
                let refusal: Refusal = serde_json::from_str(data)?;
                self.refused(refusal.key, HiggsError::Forbidden(refusal.reason));
            }
            "closing" => {
                let closing: Closing = serde_json::from_str(data)?;
                if closing.reason == "replaced" {
                    self.replaced();
                } else {
                    self.disconnected();
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn replaced(&mut self) {
        self.replaced = true;
        self.reader = None;
        self.reconnect_at = None;
        self.grace_until = None;
        self.mutations.clear();
        self.abort_tasks();
        for (_, entry) in self.entries.drain() {
            for (_, mut subscriber) in entry.subscribers {
                if let Some(ready) = subscriber.ready.take() {
                    let _ = ready.send(Err(HiggsError::StreamReplaced));
                } else {
                    subscriber.status(0);
                }
            }
        }
    }
}

#[derive(Deserialize)]
struct Registration {
    accepted: bool,
    #[serde(default)]
    reason: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Status {
    #[serde(flatten)]
    key: Key,
    subscribed_nodes: usize,
}

#[derive(Deserialize)]
struct Update {
    #[serde(flatten)]
    key: Key,
    record: JsonValue,
}

#[derive(Deserialize)]
struct Refusal {
    #[serde(flatten)]
    key: Key,
    reason: String,
}

#[derive(Deserialize)]
struct Closing {
    reason: String,
}

async fn post_batch(transport: &Transport, body: JsonValue) -> Result<Vec<Registration>> {
    #[derive(Deserialize)]
    struct Batch {
        targets: Vec<Registration>,
    }
    let response = transport
        .request(Method::POST, "subscriptions", &[], Some(&body))
        .await?;
    let batch: Batch = json_body(expect_status(response, StatusCode::OK).await?).await?;
    Ok(batch.targets)
}

async fn delete_path(transport: &Transport, path: &str) {
    let result = transport.request(Method::DELETE, path, &[], None).await;
    match result {
        Ok(response)
            if matches!(
                response.status(),
                StatusCode::NO_CONTENT | StatusCode::NOT_FOUND
            ) => {}
        Ok(response) => {
            tracing::debug!(status = %response.status(), "Higgs subscription deletion failed")
        }
        Err(error) => tracing::debug!(%error, "Higgs subscription deletion failed"),
    }
}

fn is_event_stream(response: &Response) -> bool {
    response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value: &HeaderValue| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|media_type| media_type.trim().eq_ignore_ascii_case("text/event-stream"))
}

async fn join_opt<T>(
    slot: &mut Option<JoinHandle<T>>,
) -> std::result::Result<T, tokio::task::JoinError> {
    match slot {
        Some(handle) => handle.await,
        None => pending().await,
    }
}

async fn wait(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => sleep_until(deadline).await,
        None => pending().await,
    }
}
