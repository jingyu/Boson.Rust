// Copyright (c) 2023 -      bosonnetwork.io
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
    fmt,
    sync::{Arc, RwLock},
    time::Duration,
};

use boson_api::{
    BoxFuture, ConnectionStatusListener, CryptoContext, CryptoIdentity, Id, Identity,
    ListenerRegistration, LookupOption, Node, NodeInfo, NodeResult, PeerInfo, Subscription,
    SubscriptionListener, Value, signature::KeyPair,
};
use reqwest::{Method, StatusCode};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value as JsonValue, json};
use tokio::{sync::Mutex, task::JoinHandle};
use url::Url;

use crate::{
    HiggsError, Result,
    codec::{WirePeer, WireValue, peer_json, value_json},
    subscriptions::Subscriptions,
    transport::{Transport, expect_status, gateway_base, json_body},
};

/// Gateway location and registered device credentials.
pub struct Options {
    gateway_url: String,
    gateway_peer_id: Id,
    user_id: Id,
    device_key: KeyPair,
    subscription_grace: Duration,
}

impl Options {
    /// Creates options for a device acting on behalf of an account.
    pub fn new(
        gateway_url: impl Into<String>,
        gateway_peer_id: Id,
        user_id: Id,
        device_key: KeyPair,
    ) -> Self {
        Self {
            gateway_url: gateway_url.into(),
            gateway_peer_id,
            user_id,
            device_key,
            subscription_grace: Duration::from_secs(10),
        }
    }

    /// How long to keep the event stream after the last target is removed.
    pub fn with_subscription_grace_period(mut self, grace: Duration) -> Self {
        self.subscription_grace = grace.max(Duration::from_millis(1));
        self
    }

    /// The configured gateway URL.
    pub fn gateway_url(&self) -> &str {
        &self.gateway_url
    }

    /// The expected gateway peer identity.
    pub fn gateway_peer_id(&self) -> &Id {
        &self.gateway_peer_id
    }

    /// The account on whose behalf the device acts.
    pub fn user_id(&self) -> &Id {
        &self.user_id
    }
}

impl fmt::Debug for Options {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Options")
            .field("gateway_url", &self.gateway_url)
            .field("gateway_peer_id", &self.gateway_peer_id)
            .field("user_id", &self.user_id)
            .field("subscription_grace", &self.subscription_grace)
            .finish_non_exhaustive()
    }
}

/// The identity and software version advertised by the Web Gateway.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct GatewayInfo {
    node_id: Id,
    peer_id: Id,
    version: Option<String>,
}

impl GatewayInfo {
    /// The super node hosting the gateway.
    pub fn node_id(&self) -> &Id {
        &self.node_id
    }

    /// The peer identity of the gateway service.
    pub fn peer_id(&self) -> &Id {
        &self.peer_id
    }

    /// The gateway version, if the gateway reported one.
    pub fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }
}

/// One page of the acting user's persistent records.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PaginatedResult<T> {
    page: u64,
    page_size: u64,
    total_pages: u64,
    total_items: u64,
    items: Vec<T>,
}

impl<T> PaginatedResult<T> {
    /// One-based page index.
    pub fn page(&self) -> u64 {
        self.page
    }

    /// Requested page size.
    pub fn page_size(&self) -> u64 {
        self.page_size
    }

    /// Number of pages available.
    pub fn total_pages(&self) -> u64 {
        self.total_pages
    }

    /// Number of matching records across all pages.
    pub fn total_items(&self) -> u64 {
        self.total_items
    }

    /// Records in this page.
    pub fn items(&self) -> &[T] {
        &self.items
    }

    /// Consumes this page and returns its records.
    pub fn into_items(self) -> Vec<T> {
        self.items
    }

    fn map<U>(self, convert: impl FnMut(T) -> U) -> PaginatedResult<U> {
        PaginatedResult {
            page: self.page,
            page_size: self.page_size,
            total_pages: self.total_pages,
            total_items: self.total_items,
            items: self.items.into_iter().map(convert).collect(),
        }
    }
}

struct Session {
    transport: Arc<Transport>,
    subscriptions: Subscriptions,
    worker: JoinHandle<()>,
}

struct State {
    info: Option<GatewayInfo>,
    lookup_option: LookupOption,
    session: Option<Session>,
}

/// A Boson device identity with DHT access through its Web Gateway.
pub struct HiggsNode {
    base: Url,
    device: Arc<CryptoIdentity>,
    user_id: Id,
    peer_id: Id,
    subscription_grace: Duration,
    state: RwLock<State>,
    lifecycle: Mutex<Option<JoinHandle<()>>>,
}

impl fmt::Debug for HiggsNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HiggsNode")
            .field("base", &self.base)
            .field("peer_id", &self.peer_id)
            .field("id", self.id())
            .field("running", &self.is_running())
            .finish()
    }
}

impl HiggsNode {
    /// Creates a stopped node. Call [Node::start] before using it.
    pub fn new(options: Options) -> Result<Self> {
        Ok(Self {
            base: gateway_base(&options.gateway_url)?,
            device: Arc::new(options.device_key.into()),
            user_id: options.user_id,
            peer_id: options.gateway_peer_id,
            subscription_grace: options.subscription_grace,
            state: RwLock::new(State {
                info: None,
                lookup_option: LookupOption::Arbitrary,
                session: None,
            }),
            lifecycle: Mutex::default(),
        })
    }

    /// The gateway information from the last successful start.
    pub fn gateway_info(&self) -> Option<GatewayInfo> {
        self.state.read().unwrap().info.clone()
    }

    async fn finish_stop(stopping: &mut Option<JoinHandle<()>>) -> Result<()> {
        if let Some(worker) = stopping {
            let result = worker.await;
            *stopping = None;
            result.map_err(|error| HiggsError::SubscriptionWorker(Arc::new(error)))?;
        }
        Ok(())
    }

    /// Fetches fresh gateway information and verifies the peer identity.
    pub async fn info(&self) -> Result<GatewayInfo> {
        let transport = self.transport()?;
        self.fetch_info(&transport).await
    }

    async fn fetch_info(&self, transport: &Transport) -> Result<GatewayInfo> {
        let response = transport.request(Method::GET, "info", &[], None).await?;
        let info: GatewayInfo = json_body(expect_status(response, StatusCode::OK).await?).await?;
        if info.peer_id != self.peer_id {
            return Err(HiggsError::GatewayMismatch {
                expected: self.peer_id,
                actual: info.peer_id,
            });
        }
        Ok(info)
    }

    /// Lists the account's persistent values.
    ///
    /// Both `page` (1-based) and `page_size` must be in `1..=i64::MAX as u64`.
    pub async fn get_all_values(
        &self,
        page: u64,
        page_size: u64,
    ) -> Result<PaginatedResult<Value>> {
        let values: PaginatedResult<WireValue> = self.page("user/values", page, page_size).await?;
        Ok(values.map(|WireValue(value)| value))
    }

    /// Lists the account's persistent peers.
    ///
    /// Both `page` (1-based) and `page_size` must be in `1..=i64::MAX as u64`.
    pub async fn get_all_peers(
        &self,
        page: u64,
        page_size: u64,
    ) -> Result<PaginatedResult<PeerInfo>> {
        let peers: PaginatedResult<WirePeer> = self.page("user/peers", page, page_size).await?;
        Ok(peers.map(|WirePeer(peer)| peer))
    }

    fn transport(&self) -> Result<Arc<Transport>> {
        self.state
            .read()
            .unwrap()
            .session
            .as_ref()
            .map(|session| session.transport.clone())
            .ok_or(HiggsError::NotRunning)
    }

    fn subscriptions(&self) -> Result<Subscriptions> {
        self.state
            .read()
            .unwrap()
            .session
            .as_ref()
            .map(|session| session.subscriptions.clone())
            .ok_or(HiggsError::NotRunning)
    }

    fn lookup_query(
        &self,
        option: Option<LookupOption>,
        expected_seq: i32,
    ) -> Result<Vec<(&'static str, String)>> {
        check_sequence(expected_seq)?;
        let mode = option.unwrap_or_else(|| self.default_lookup_option());
        let mut query = vec![("mode", mode.to_string().to_ascii_lowercase())];
        if expected_seq >= 0 {
            query.push(("seq", expected_seq.to_string()));
        }
        Ok(query)
    }

    async fn get<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, String)],
    ) -> Result<Option<T>> {
        let response = self
            .transport()?
            .request(Method::GET, path, query, None)
            .await?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        json_body(expect_status(response, StatusCode::OK).await?)
            .await
            .map(Some)
    }

    async fn page<T: DeserializeOwned>(
        &self,
        path: &str,
        page: u64,
        page_size: u64,
    ) -> Result<PaginatedResult<T>> {
        if page == 0 || page_size == 0 || page > i64::MAX as u64 || page_size > i64::MAX as u64 {
            return Err(HiggsError::InvalidInput(
                "page and page size must be in 1..=i64::MAX",
            ));
        }
        let query = [
            ("page", page.to_string()),
            ("pageSize", page_size.to_string()),
        ];
        Ok(self
            .get(path, &query)
            .await?
            .unwrap_or_else(|| PaginatedResult {
                page,
                page_size,
                total_pages: 0,
                total_items: 0,
                items: Vec::new(),
            }))
    }

    async fn write_record(
        &self,
        path: &str,
        field: &str,
        record: JsonValue,
        expected_seq: i32,
        persistent: bool,
    ) -> Result<()> {
        check_sequence(expected_seq)?;
        let mut body = json!({ field: record });
        if expected_seq >= 0 {
            body["expectedSequenceNumber"] = json!(expected_seq);
        }
        if persistent {
            body["persistent"] = json!(true);
        }
        let response = self
            .transport()?
            .request(Method::POST, path, &[], Some(&body))
            .await?;
        expect_status(response, StatusCode::CREATED)
            .await?
            .bytes()
            .await?;
        Ok(())
    }

    async fn delete(&self, path: &str) -> Result<bool> {
        let response = self
            .transport()?
            .request(Method::DELETE, path, &[], None)
            .await?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(false);
        }
        expect_status(response, StatusCode::NO_CONTENT).await?;
        Ok(true)
    }
}

impl Identity for HiggsNode {
    fn id(&self) -> &Id {
        self.device.id()
    }

    fn sign(&self, data: &[u8]) -> boson_api::Result<Vec<u8>> {
        self.device.sign(data)
    }

    fn sign_into(&self, data: &[u8], signature: &mut [u8]) -> boson_api::Result<usize> {
        self.device.sign_into(data, signature)
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> boson_api::Result<bool> {
        self.device.verify(data, signature)
    }

    fn encrypt(&self, receiver: &Id, data: &[u8]) -> boson_api::Result<Vec<u8>> {
        self.device.encrypt(receiver, data)
    }

    fn encrypt_into(
        &self,
        receiver: &Id,
        data: &[u8],
        cipher: &mut [u8],
    ) -> boson_api::Result<usize> {
        self.device.encrypt_into(receiver, data, cipher)
    }

    fn decrypt(&self, sender: &Id, data: &[u8]) -> boson_api::Result<Vec<u8>> {
        self.device.decrypt(sender, data)
    }

    fn decrypt_into(&self, sender: &Id, data: &[u8], plain: &mut [u8]) -> boson_api::Result<usize> {
        self.device.decrypt_into(sender, data, plain)
    }

    fn encrypt_with_nonce(
        &self,
        receiver: &Id,
        nonce: &[u8],
        data: &[u8],
    ) -> boson_api::Result<Vec<u8>> {
        self.device.encrypt_with_nonce(receiver, nonce, data)
    }

    fn decrypt_with_nonce(
        &self,
        sender: &Id,
        nonce: &[u8],
        data: &[u8],
    ) -> boson_api::Result<Vec<u8>> {
        self.device.decrypt_with_nonce(sender, nonce, data)
    }

    fn encrypt_with_nonce_into(
        &self,
        receiver: &Id,
        nonce: &[u8],
        data: &[u8],
        cipher: &mut [u8],
    ) -> boson_api::Result<usize> {
        self.device
            .encrypt_with_nonce_into(receiver, nonce, data, cipher)
    }

    fn decrypt_with_nonce_into(
        &self,
        sender: &Id,
        nonce: &[u8],
        data: &[u8],
        plain: &mut [u8],
    ) -> boson_api::Result<usize> {
        self.device
            .decrypt_with_nonce_into(sender, nonce, data, plain)
    }

    fn create_crypto_context(&self, id: &Id) -> boson_api::Result<CryptoContext> {
        self.device.create_crypto_context(id)
    }
}

struct HiggsListenerRegistration;

impl ListenerRegistration for HiggsListenerRegistration {
    fn close(&mut self) {}
}

impl Node for HiggsNode {
    fn node_info(&self) -> Option<NodeInfo> {
        None
    }

    /// The local Higgs protocol version followed by the advertised gateway version.
    fn version(&self) -> String {
        let state = self.state.read().unwrap();
        let version = state
            .info
            .as_ref()
            .and_then(GatewayInfo::version)
            .unwrap_or("N/A");
        format!("Higgs/1:{version}")
    }

    /// Sets the lookup mode used when a caller does not supply one.
    fn set_default_lookup_option(&self, option: LookupOption) {
        self.state.write().unwrap().lookup_option = option;
    }

    /// Returns the default lookup mode.
    fn default_lookup_option(&self) -> LookupOption {
        self.state.read().unwrap().lookup_option
    }

    fn add_connection_status_listener(
        &self,
        _listener: Box<dyn ConnectionStatusListener>,
    ) -> Box<dyn ListenerRegistration> {
        Box::new(HiggsListenerRegistration)
    }

    /// Connects to the configured gateway and verifies its peer identity.
    fn start(&self) -> BoxFuture<'_, NodeResult<()>> {
        Box::pin(async move {
            let mut stopping = self.lifecycle.lock().await;
            Self::finish_stop(&mut stopping).await?;
            if self.is_running() {
                return Err(HiggsError::AlreadyRunning.into());
            }

            let transport = Arc::new(Transport::new(
                self.base.clone(),
                self.device.clone(),
                self.user_id,
                self.peer_id,
            )?);
            let info = self.fetch_info(&transport).await?;
            let (subscriptions, worker) =
                Subscriptions::start(transport.clone(), self.subscription_grace);
            let mut state = self.state.write().unwrap();
            state.info = Some(info);
            state.session = Some(Session {
                transport,
                subscriptions,
                worker,
            });
            Ok(())
        })
    }

    /// Ends subscriptions, releases the gateway stream and stops accepting requests.
    ///
    /// Stopping an already stopped node is a no-op and returns `Ok(())`.
    fn stop(&self) -> BoxFuture<'_, NodeResult<()>> {
        Box::pin(async move {
            let mut stopping = self.lifecycle.lock().await;
            let session = self.state.write().unwrap().session.take();
            if let Some(session) = session {
                session.subscriptions.stop();
                *stopping = Some(session.worker);
            }
            Self::finish_stop(&mut stopping).await?;
            Ok(())
        })
    }

    /// Whether the node is ready for requests.
    fn is_running(&self) -> bool {
        self.state.read().unwrap().session.is_some()
    }

    fn bootstrap<'a>(&'a self, _nodes: &'a [NodeInfo]) -> BoxFuture<'a, NodeResult<()>> {
        Box::pin(async { Ok(()) })
    }

    /// Finds an embedded DHT node.
    fn find_node<'a>(
        &'a self,
        id: &'a Id,
        option: Option<LookupOption>,
    ) -> BoxFuture<'a, NodeResult<Option<NodeInfo>>> {
        Box::pin(async move {
            let query = self.lookup_query(option, -1)?;
            let node: Option<NodeInfo> = self
                .get(&format!("nodes/{}", id.to_base58()), &query)
                .await?;
            if let Some(node) = &node
                && node.id() != id
            {
                return Err(HiggsError::Protocol("node ID mismatch").into());
            }
            Ok(node)
        })
    }

    /// Finds a value through the gateway. Use `-1` for any sequence number.
    fn find_value<'a>(
        &'a self,
        id: &'a Id,
        expected_seq: i32,
        option: Option<LookupOption>,
    ) -> BoxFuture<'a, NodeResult<Option<Value>>> {
        Box::pin(async move {
            let query = self.lookup_query(option, expected_seq)?;
            let value: Option<WireValue> = self
                .get(&format!("values/{}", id.to_base58()), &query)
                .await?;
            Ok(verify_value_id(value, id)?)
        })
    }

    /// Finds the requested positive number of peers through the gateway. Use `-1`
    /// for any sequence number.
    fn find_peer<'a>(
        &'a self,
        id: &'a Id,
        expected_seq: i32,
        expected_count: usize,
        option: Option<LookupOption>,
    ) -> BoxFuture<'a, NodeResult<Vec<PeerInfo>>> {
        Box::pin(async move {
            if expected_count == 0 || expected_count > i32::MAX as usize {
                return Err(HiggsError::InvalidInput("peer count must be in 1..=i32::MAX").into());
            }
            let mut query = self.lookup_query(option, expected_seq)?;
            query.push(("count", expected_count.to_string()));
            let peers: Option<Vec<WirePeer>> = self
                .get(&format!("peers/{}", id.to_base58()), &query)
                .await?;
            Ok(verify_peer_ids(peers, id)?)
        })
    }

    /// Stores a value in the DHT through this gateway.
    fn store_value<'a>(
        &'a self,
        value: &'a Value,
        expected_seq: i32,
        persistent: bool,
    ) -> BoxFuture<'a, NodeResult<()>> {
        Box::pin(async move {
            if !value.is_valid() {
                return Err(HiggsError::InvalidInput("invalid DHT value").into());
            }
            self.write_record(
                "values",
                "value",
                value_json(value)?,
                expected_seq,
                persistent,
            )
            .await?;
            Ok(())
        })
    }

    /// Announces a peer in the DHT through this gateway.
    fn announce_peer<'a>(
        &'a self,
        peer: &'a PeerInfo,
        expected_seq: i32,
        persistent: bool,
    ) -> BoxFuture<'a, NodeResult<()>> {
        Box::pin(async move {
            if !peer.is_valid() {
                return Err(HiggsError::InvalidInput("invalid DHT peer").into());
            }
            self.write_record("peers", "peer", peer_json(peer)?, expected_seq, persistent)
                .await?;
            Ok(())
        })
    }

    fn subscribe_value<'a>(
        &'a self,
        id: &'a Id,
        known_seq: i32,
        listener: Box<dyn SubscriptionListener<Value>>,
    ) -> BoxFuture<'a, NodeResult<Box<dyn Subscription>>> {
        Box::pin(async move {
            check_sequence(known_seq)?;
            let subscription = self.subscriptions()?.value(*id, known_seq, listener).await?;
            Ok(Box::new(subscription) as Box<dyn Subscription>)
        })
    }

    fn subscribe_peer<'a>(
        &'a self,
        id: &'a Id,
        listener: Box<dyn SubscriptionListener<PeerInfo>>,
    ) -> BoxFuture<'a, NodeResult<Box<dyn Subscription>>> {
        Box::pin(async move {
            let subscription = self.subscriptions()?.peer(*id, listener).await?;
            Ok(Box::new(subscription) as Box<dyn Subscription>)
        })
    }

    /// Reads an account's persistent value.
    fn get_value<'a>(&'a self, id: &'a Id) -> BoxFuture<'a, NodeResult<Option<Value>>> {
        Box::pin(async move {
            let value: Option<WireValue> = self
                .get(&format!("user/values/{}", id.to_base58()), &[])
                .await?;
            Ok(verify_value_id(value, id)?)
        })
    }

    /// Removes an account's persistent value. Returns whether it was present.
    fn remove_value<'a>(&'a self, id: &'a Id) -> BoxFuture<'a, NodeResult<bool>> {
        Box::pin(async move { Ok(self.delete(&format!("user/values/{}", id.to_base58())).await?) })
    }

    /// Reads the account's persistent peers under an identity.
    fn get_peers<'a>(&'a self, id: &'a Id) -> BoxFuture<'a, NodeResult<Vec<PeerInfo>>> {
        Box::pin(async move {
            let peers: Option<Vec<WirePeer>> = self
                .get(&format!("user/peers/{}", id.to_base58()), &[])
                .await?;
            Ok(verify_peer_ids(peers, id)?)
        })
    }

    /// Reads one of the account's persistent peers.
    fn get_peer<'a>(
        &'a self,
        id: &'a Id,
        fingerprint: u64,
    ) -> BoxFuture<'a, NodeResult<Option<PeerInfo>>> {
        Box::pin(async move {
            let peer: Option<WirePeer> = self.get(&user_peer_path(id, fingerprint), &[]).await?;
            match peer {
                Some(WirePeer(peer)) if peer.id() == id && peer.fingerprint() == fingerprint => {
                    Ok(Some(peer))
                }
                Some(_) => Err(HiggsError::Protocol("peer identity mismatch").into()),
                None => Ok(None),
            }
        })
    }

    /// Removes all persistent peers under an identity. Returns whether any were present.
    fn remove_peers<'a>(&'a self, id: &'a Id) -> BoxFuture<'a, NodeResult<bool>> {
        Box::pin(async move { Ok(self.delete(&format!("user/peers/{}", id.to_base58())).await?) })
    }

    /// Removes one persistent peer. Returns whether it was present.
    fn remove_peer<'a>(
        &'a self,
        id: &'a Id,
        fingerprint: u64,
    ) -> BoxFuture<'a, NodeResult<bool>> {
        Box::pin(async move { Ok(self.delete(&user_peer_path(id, fingerprint)).await?) })
    }
}

fn user_peer_path(id: &Id, fingerprint: u64) -> String {
    format!("user/peers/{}/{}", id.to_base58(), fingerprint as i64)
}

fn verify_value_id(value: Option<WireValue>, expected: &Id) -> Result<Option<Value>> {
    match value {
        Some(WireValue(value)) if value.id() == *expected => Ok(Some(value)),
        Some(_) => Err(HiggsError::Protocol("value ID mismatch")),
        None => Ok(None),
    }
}

fn verify_peer_ids(peers: Option<Vec<WirePeer>>, expected: &Id) -> Result<Vec<PeerInfo>> {
    let mut result = Vec::new();
    for WirePeer(peer) in peers.unwrap_or_default() {
        if peer.id() != expected {
            return Err(HiggsError::Protocol("peer ID mismatch"));
        }
        result.push(peer);
    }
    Ok(result)
}

fn check_sequence(seq: i32) -> Result<()> {
    if seq < -1 {
        return Err(HiggsError::InvalidInput(
            "sequence number must be at least -1",
        ));
    }
    Ok(())
}
