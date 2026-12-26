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

//! Live Higgs tests using a registered test account and device.

use std::{future::Future, str::FromStr, time::Duration};

use boson::{
    higgs::{HiggsError, HiggsNode, Options},
    signature::KeyPair,
    ConnectionStatusListener, CryptoIdentity, EncryptedBuilder, Id, Identity,
    ImmutableBuilder, LookupOption, Node, NodeError, NodeErrorKind, NodeInfo, PeerInfo,
    SignedBuilder, SubscriptionListener,
};

type Error = Box<dyn std::error::Error + Send + Sync>;
type Result<T> = std::result::Result<T, Error>;
use serial_test::serial;
use tokio::{
    sync::watch,
    time::{sleep, timeout, Instant},
};

use crate::testenv;

const SUBSCRIPTION_TIMEOUT: Duration = Duration::from_secs(45);
const RATE_LIMIT_WAIT: Duration = Duration::from_secs(60);

struct ConnectionListener;

impl ConnectionStatusListener for ConnectionListener {}

trait RateLimitDelay {
    fn rate_limit_delay(&self) -> Option<Duration>;
}

impl RateLimitDelay for HiggsError {
    fn rate_limit_delay(&self) -> Option<Duration> {
        match self {
            HiggsError::RateLimited { retry_after, .. } => *retry_after,
            _ => None,
        }
    }
}

impl RateLimitDelay for NodeError {
    fn rate_limit_delay(&self) -> Option<Duration> {
        (self.kind() == NodeErrorKind::RateLimited)
            .then(|| {
                self.downcast_ref::<HiggsError>()
                    .and_then(HiggsError::retry_after)
            })
            .flatten()
    }
}

async fn request<T, E, F>(send: impl Fn() -> F) -> std::result::Result<T, E>
where
    E: RateLimitDelay,
    F: Future<Output = std::result::Result<T, E>>,
{
    let deadline = Instant::now() + RATE_LIMIT_WAIT;
    let mut result = send().await;
    for backoff in [1, 2, 4, 8] {
        match &result {
            Err(error) => {
                let Some(delay) = error.rate_limit_delay() else {
                    break;
                };
                let wait = delay.max(Duration::from_secs(backoff));
                if wait > deadline.saturating_duration_since(Instant::now()) {
                    break;
                }
                sleep(wait).await;
                result = send().await;
            }
            Ok(_) => break,
        }
    }
    result
}

#[tokio::test(flavor = "current_thread")]
async fn returns_rate_limit_immediately_when_retry_after_exceeds_budget() {
    use std::{
        cell::Cell,
        future::ready,
        pin::pin,
        task::{Context, Poll, Waker},
    };

    let attempts = Cell::new(0);
    let retry_after = Duration::from_secs(61);
    let mut response = pin!(request(|| {
        attempts.set(attempts.get() + 1);
        ready(Err::<(), NodeError>(
            HiggsError::RateLimited {
                message: "Rate limit exceeded".to_owned(),
                retry_after: Some(retry_after),
            }
            .into(),
        ))
    }));

    let mut context = Context::from_waker(Waker::noop());
    let Poll::Ready(Err(error)) = response.as_mut().poll(&mut context) else {
        panic!("Expected the rate-limit error on the first poll");
    };
    assert_eq!(error.kind(), NodeErrorKind::RateLimited);
    let source = error.downcast_ref::<HiggsError>().unwrap();
    assert_eq!(source.status().map(|status| status.as_u16()), Some(429));
    assert_eq!(source.retry_after(), Some(retry_after));
    assert_eq!(attempts.get(), 1);
}

fn setting<T: FromStr>(name: &str) -> T {
    let value = testenv::var(name).unwrap_or_else(|| panic!("Set {name} for the live Higgs tests"));
    assert!(
        !value.trim().is_empty(),
        "Set {name} for the live Higgs tests"
    );
    value
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("Invalid {name}"))
}

fn test_node() -> Result<(HiggsNode, Id)> {
    let peer_id = setting("BOSON_TEST_WEBGATEWAY_PEER_ID");
    let host: String = setting("BOSON_TEST_WEBGATEWAY_HOST");
    let port: u16 = setting("BOSON_TEST_WEBGATEWAY_PORT");
    let user_key: KeyPair = setting("BOSON_TEST_DIRECTOR_USER_KEY");
    let user_id = Id::from(user_key.public_key());
    let device_key = setting("BOSON_TEST_DEVICE_KEY");
    let options = Options::new(
        format!("https://{host}:{port}"),
        peer_id,
        user_id,
        device_key,
    )
    .with_subscription_grace_period(Duration::from_millis(250));
    Ok((HiggsNode::new(options)?, peer_id))
}

#[tokio::test(flavor = "current_thread")]
#[serial]
async fn connects_to_the_gateway_and_reads_account_storage() -> Result<()> {
    let (node, peer_id) = test_node()?;
    let mut registration = node.add_connection_status_listener(Box::new(ConnectionListener));
    assert!(!node.is_running());
    assert!(node.gateway_info().is_none());
    request(|| node.start()).await?;
    assert!(node.is_running());
    assert!(matches!(
        node.start().await,
        Err(error)
            if error.kind() == NodeErrorKind::AlreadyRunning
                && matches!(
                    error.downcast_ref::<HiggsError>(),
                    Some(HiggsError::AlreadyRunning)
                )
    ));

    let result = async {
        let info = request(|| node.info()).await?;
        assert_eq!(node.gateway_info().as_ref(), Some(&info));
        assert_eq!(
            node.version(),
            format!("Higgs/1:{}", info.version().unwrap_or("N/A"))
        );
        assert!(node.node_info().is_none());
        node.set_default_lookup_option(LookupOption::Local);
        assert_eq!(node.default_lookup_option(), LookupOption::Local);

        let unknown_id = Id::random();
        let contact = NodeInfo::new(unknown_id, "192.0.2.1:39001".parse()?);
        node.bootstrap_one(&contact).await?;
        node.bootstrap(&[contact]).await?;
        assert!(request(|| node.find_node(&unknown_id, None))
            .await?
            .is_none());

        let values = request(|| node.get_all_values(1, 1)).await?;
        let peers = request(|| node.get_all_peers(2, 1)).await?;
        Ok::<_, Error>((info, values, peers))
    }
    .await;

    registration.close();
    registration.close();
    let stopped = node.stop().await;
    let (info, values, peers) = result?;
    stopped?;

    assert_eq!(info.peer_id(), &peer_id);
    assert_ne!(info.node_id(), node.id());
    assert_eq!(values.page(), 1);
    assert_eq!(peers.page(), 2);
    assert_eq!(values.page_size(), 1);
    assert_eq!(peers.page_size(), 1);
    assert!(values.items().len() <= 1);
    assert!(peers.items().len() <= 1);
    assert!(!node.is_running());
    assert!(matches!(node.info().await, Err(HiggsError::NotRunning)));
    node.stop().await?;
    request(|| node.start()).await?;
    assert!(node.is_running());
    node.stop().await?;
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[serial]
async fn round_trips_peers_and_removes_one_fingerprint_or_the_whole_group() -> Result<()> {
    let owner = KeyPair::random();
    let peer = PeerInfo::builder("https://higgs.example.test")
        .with_key(owner.clone())
        .with_fingerprint(u64::MAX)
        .with_sequence_number(7)
        .build()?;
    let sibling = PeerInfo::builder("https://higgs.example.test/second")
        .with_key(owner)
        .with_fingerprint(1)
        .with_sequence_number(8)
        .build()?;
    let id = peer.id();
    let fingerprint = peer.fingerprint();
    let (node, _) = test_node()?;
    request(|| node.start()).await?;

    let result = async {
        request(|| node.announce_peer(&peer, -1, true)).await?;
        request(|| node.announce_peer(&sibling, -1, true)).await?;
        let single = request(|| node.get_peer(id, fingerprint)).await?;
        let stored = request(|| node.get_peers(id)).await?;
        let found = request(|| node.find_peer(id, -1, 2, Some(LookupOption::Local))).await?;
        let removed = request(|| node.remove_peer(id, fingerprint)).await?;
        let remaining = request(|| node.get_peers(id)).await?;
        Ok::<_, Error>((single, stored, found, removed, remaining))
    }
    .await;
    let removed_group = request(|| node.remove_peers(id)).await;
    let removed_again = request(|| node.remove_peers(id)).await;
    let missing = request(|| node.get_peer(id, fingerprint)).await;
    let stopped = node.stop().await;

    let (single, stored, found, removed, remaining) = result?;
    assert_eq!(single.as_ref(), Some(&peer));
    for peers in [&stored, &found] {
        assert_eq!(peers.len(), 2);
        assert!(peers.contains(&peer));
        assert!(peers.contains(&sibling));
    }
    assert!(removed);
    assert_eq!(remaining, vec![sibling]);
    assert!(removed_group?);
    assert!(!removed_again?);
    assert!(missing?.is_none());
    stopped?;
    Ok(())
}

struct WatcherCount(watch::Sender<Option<usize>>);

impl<T> SubscriptionListener<T> for WatcherCount {
    fn on_update(&self, _: &T) {}

    fn on_status_change(&self, subscribed_nodes: usize) {
        self.0.send_replace(Some(subscribed_nodes));
    }
}

#[tokio::test(flavor = "current_thread")]
#[serial]
async fn round_trips_a_value_and_receives_sse_subscription_status() -> Result<()> {
    let owner = KeyPair::random();
    let value = SignedBuilder::new(b"Higgs test value")
        .with_keypair(&owner)
        .with_sequence_number(257)
        .build()?;
    let updated = SignedBuilder::new(b"Updated Higgs test value")
        .with_keypair(&owner)
        .with_sequence_number(258)
        .build()?;
    let target = value.id();
    let (node, _) = test_node()?;
    request(|| node.start()).await?;

    let result = async {
        request(|| node.store_value(&value, -1, true)).await?;
        let (watching, mut status) = watch::channel(None);
        let subscription = timeout(
            SUBSCRIPTION_TIMEOUT,
            request(|| {
                node.subscribe_value(
                    &target,
                    value.sequence_number(),
                    Box::new(WatcherCount(watching.clone())),
                )
            }),
        )
        .await
        .map_err(|_| "Timed out waiting for the gateway's initial subscription status")??;
        let status = *timeout(SUBSCRIPTION_TIMEOUT, status.wait_for(Option::is_some))
            .await
            .map_err(|_| "Timed out waiting for the subscription status callback")??;
        let count = subscription.subscribed_nodes();
        let subscribed_target = *subscription.target();

        subscription.cancel().await;
        let conflict =
            request(|| node.store_value(&updated, value.sequence_number() - 1, true)).await;
        let found = request(|| {
            node.find_value(&target, value.sequence_number(), Some(LookupOption::Local))
        })
        .await?;
        let stored = request(|| node.get_value(&target)).await?;
        request(|| node.store_value(&updated, value.sequence_number(), false)).await?;
        let updated_lookup = request(|| {
            node.find_value(
                &target,
                updated.sequence_number(),
                Some(LookupOption::Local),
            )
        })
        .await?;
        let persistent = request(|| node.get_value(&target)).await?;
        Ok::<_, Error>((
            status,
            count,
            subscribed_target,
            conflict,
            found,
            stored,
            updated_lookup,
            persistent,
            subscription.is_cancelled(),
        ))
    }
    .await;

    let removed = request(|| node.remove_value(&target)).await;
    let stopped = node.stop().await;
    let (
        status,
        count,
        subscribed_target,
        conflict,
        found,
        stored,
        updated_lookup,
        persistent,
        cancelled,
    ) = result?;
    assert_eq!(subscribed_target, target);
    assert_eq!(status, Some(count));
    assert!(matches!(
        conflict,
        Err(error)
            if error.kind() == NodeErrorKind::PreconditionFailed
                && matches!(
                    error.downcast_ref::<HiggsError>(),
                    Some(HiggsError::PreconditionFailed(_))
                )
    ));
    assert_eq!(found.as_ref(), Some(&value));
    assert_eq!(stored.as_ref(), Some(&value));
    assert_eq!(updated_lookup.as_ref(), Some(&updated));
    assert!(persistent.is_none());
    assert!(cancelled);
    assert!(!removed?);
    stopped?;
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[serial]
async fn round_trips_immutable_and_encrypted_values() -> Result<()> {
    let random_data = Id::random();
    let immutable = ImmutableBuilder::new(random_data.as_bytes()).build()?;
    let owner = KeyPair::random();
    let recipient = CryptoIdentity::from(KeyPair::random());
    let payload = b"Higgs encrypted value";
    let encrypted = EncryptedBuilder::new(payload, recipient.id())
        .with_keypair(&owner)
        .with_sequence_number(513)
        .build()?;
    let (node, _) = test_node()?;
    request(|| node.start()).await?;
    let result = async {
        for value in [immutable, encrypted] {
            let target = value.id();
            let read = async {
                request(|| node.store_value(&value, -1, true)).await?;
                request(|| node.get_value(&target)).await
            }
            .await;
            let removed = request(|| node.remove_value(&target)).await;
            let missing = request(|| node.get_value(&target)).await;

            let stored = read?.ok_or("Stored value was missing")?;
            assert_eq!(stored, value);
            if stored.is_encrypted() {
                assert_eq!(stored.decrypt_data(&recipient)?, payload);
            }
            assert!(removed?);
            assert!(missing?.is_none());
        }
        Ok::<_, Error>(())
    }
    .await;
    let stopped = node.stop().await;
    result?;
    stopped?;
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[serial]
async fn stopping_the_node_ends_an_active_peer_subscription() -> Result<()> {
    let (node, _) = test_node()?;
    request(|| node.start()).await?;
    let target = Id::random();
    let (watching, mut status) = watch::channel(None);
    let result = async {
        let subscription = timeout(
            SUBSCRIPTION_TIMEOUT,
            request(|| node.subscribe_peer(&target, Box::new(WatcherCount(watching.clone())))),
        )
        .await
        .map_err(|_| "Timed out waiting for the gateway's peer subscription status")??;
        let status = *timeout(SUBSCRIPTION_TIMEOUT, status.wait_for(Option::is_some))
            .await
            .map_err(|_| "Timed out waiting for the peer subscription callback")??;
        Ok::<_, Error>((status, subscription.subscribed_nodes(), subscription))
    }
    .await;
    let stopped = node.stop().await;
    let (status, count, subscription) = result?;
    stopped?;

    assert_eq!(subscription.target(), &target);
    assert_eq!(status, Some(count));
    assert!(subscription.is_cancelled());
    assert_eq!(subscription.subscribed_nodes(), 0);
    subscription.cancel().await;
    Ok(())
}
