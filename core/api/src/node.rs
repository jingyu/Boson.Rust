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

//! Operations shared by embedded and gateway-backed Boson nodes.

use std::{future::Future, pin::Pin};

use crate::{
    ConnectionStatusListener, Id, Identity, ListenerRegistration, LookupOption, NodeError,
    NodeInfo, PeerInfo, Subscription, SubscriptionListener, Value,
};

/// Boxed `Send` future returned by dyn-compatible async trait methods.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Result returned by [`Node`] operations.
pub type NodeResult<T> = Result<T, NodeError>;

/// A Boson identity with access to the DHT.
///
/// Storage operations act on node-local storage for an embedded node and on
/// the account's persistent gateway storage for a gateway-backed node.
pub trait Node: Identity + Send + Sync {
    /// Returns this node's advertised DHT contact, if available.
    fn node_info(&self) -> Option<NodeInfo>;

    /// Returns this node's software version.
    fn version(&self) -> String;

    /// Sets the fallback mode for lookups without an explicit mode.
    fn set_default_lookup_option(&self, option: LookupOption);

    /// Returns the fallback lookup mode.
    fn default_lookup_option(&self) -> LookupOption;

    /// Registers a listener for DHT connection changes.
    ///
    /// Keep the returned handle alive to receive callbacks. Closing or dropping it detaches
    /// only that registration. Callbacks admitted for delivery can finish. Gateway nodes
    /// return a no-op registration.
    #[must_use = "keep the registration alive to receive callbacks"]
    fn add_connection_status_listener(
        &self,
        listener: Box<dyn ConnectionStatusListener>,
    ) -> Box<dyn ListenerRegistration>;

    /// Starts the node and makes it ready for requests.
    fn start(&self) -> BoxFuture<'_, NodeResult<()>>;

    /// Stops the node and releases session resources.
    ///
    /// Stopping an already stopped node is a no-op and returns `Ok(())`.
    fn stop(&self) -> BoxFuture<'_, NodeResult<()>>;

    /// Returns whether the node is ready for requests.
    fn is_running(&self) -> bool;

    /// Introduces one DHT contact to an embedded node.
    fn bootstrap_one<'a>(&'a self, node: &'a NodeInfo) -> BoxFuture<'a, NodeResult<()>> {
        self.bootstrap(std::slice::from_ref(node))
    }

    /// Introduces DHT contacts to an embedded node.
    fn bootstrap<'a>(&'a self, nodes: &'a [NodeInfo]) -> BoxFuture<'a, NodeResult<()>>;

    /// Finds a DHT node by identity.
    fn find_node<'a>(
        &'a self,
        id: &'a Id,
        option: Option<LookupOption>,
    ) -> BoxFuture<'a, NodeResult<Option<NodeInfo>>>;

    /// Finds a DHT value. Use `-1` when no sequence floor is required.
    fn find_value<'a>(
        &'a self,
        id: &'a Id,
        expected_seq: i32,
        option: Option<LookupOption>,
    ) -> BoxFuture<'a, NodeResult<Option<Value>>>;

    /// Looks for the requested positive number of peers. Use `-1` for any sequence.
    fn find_peer<'a>(
        &'a self,
        id: &'a Id,
        expected_seq: i32,
        expected_count: usize,
        option: Option<LookupOption>,
    ) -> BoxFuture<'a, NodeResult<Vec<PeerInfo>>>;

    /// Stores a value. Use `-1` when no write precondition is required.
    fn store_value<'a>(
        &'a self,
        value: &'a Value,
        expected_seq: i32,
        persistent: bool,
    ) -> BoxFuture<'a, NodeResult<()>>;

    /// Announces a peer. Use `-1` when no write precondition is required.
    fn announce_peer<'a>(
        &'a self,
        peer: &'a PeerInfo,
        expected_seq: i32,
        persistent: bool,
    ) -> BoxFuture<'a, NodeResult<()>>;

    /// Subscribes to validated value updates newer than `known_seq`. Use `-1` for an initial snapshot.
    ///
    /// The listener receives updates and watcher counts. Call [Subscription::cancel] to unsubscribe.
    fn subscribe_value<'a>(
        &'a self,
        id: &'a Id,
        known_seq: i32,
        listener: Box<dyn SubscriptionListener<Value>>,
    ) -> BoxFuture<'a, NodeResult<Box<dyn Subscription>>>;

    /// Subscribes to current, new, and updated peer records under an identity.
    ///
    /// The listener receives updates and watcher counts. Call [Subscription::cancel] to unsubscribe.
    fn subscribe_peer<'a>(
        &'a self,
        id: &'a Id,
        listener: Box<dyn SubscriptionListener<PeerInfo>>,
    ) -> BoxFuture<'a, NodeResult<Box<dyn Subscription>>>;

    /// Reads a value from the node's storage.
    fn get_value<'a>(&'a self, id: &'a Id) -> BoxFuture<'a, NodeResult<Option<Value>>>;

    /// Removes a value from the node's storage and returns whether it was present.
    fn remove_value<'a>(&'a self, id: &'a Id) -> BoxFuture<'a, NodeResult<bool>>;

    /// Reads all stored peers under an identity.
    fn get_peers<'a>(&'a self, id: &'a Id) -> BoxFuture<'a, NodeResult<Vec<PeerInfo>>>;

    /// Reads one stored peer by identity and fingerprint.
    fn get_peer<'a>(
        &'a self,
        id: &'a Id,
        fingerprint: u64,
    ) -> BoxFuture<'a, NodeResult<Option<PeerInfo>>>;

    /// Removes all peers under an identity and returns whether any were present.
    fn remove_peers<'a>(&'a self, id: &'a Id) -> BoxFuture<'a, NodeResult<bool>>;

    /// Removes a peer by identity and fingerprint and returns whether it was present.
    fn remove_peer<'a>(
        &'a self,
        id: &'a Id,
        fingerprint: u64,
    ) -> BoxFuture<'a, NodeResult<bool>>;
}

const _: Option<&dyn Node> = None;
