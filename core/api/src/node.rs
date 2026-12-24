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

use std::{fmt, future::Future};

use crate::{
    ConnectionStatusListener, Id, Identity, ListenerRegistration, LookupOption, NodeInfo, PeerInfo,
    Subscription, SubscriptionListener, Value,
};

/// A Boson identity with access to the DHT.
///
/// Storage operations act on node-local storage for an embedded node and on
/// the account's persistent gateway storage for a gateway-backed node.
pub trait Node: Identity + Send + Sync {
    /// Error returned by this node's operations.
    type Error: Into<crate::Error> + fmt::Debug + fmt::Display + Send + Sync + 'static;

    /// Handle returned by [`Node::subscribe_value`] and [`Node::subscribe_peer`].
    type Subscription: Subscription + 'static;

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
    fn add_connection_status_listener(
        &self,
        listener: impl ConnectionStatusListener + 'static,
    ) -> impl ListenerRegistration + 'static;

    /// Starts the node and makes it ready for requests.
    fn start(&self) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Stops the node and releases session resources.
    ///
    /// Stopping an already stopped node is a no-op and returns `Ok(())`.
    fn stop(&self) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Returns whether the node is ready for requests.
    fn is_running(&self) -> bool;

    /// Introduces one DHT contact to an embedded node.
    fn bootstrap_one(&self, node: &NodeInfo) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.bootstrap(std::slice::from_ref(node))
    }

    /// Introduces DHT contacts to an embedded node.
    fn bootstrap(&self, nodes: &[NodeInfo]) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Finds a DHT node by identity.
    fn find_node(
        &self,
        id: &Id,
        option: Option<LookupOption>,
    ) -> impl Future<Output = Result<Option<NodeInfo>, Self::Error>> + Send;

    /// Finds a DHT value. Use `-1` when no sequence floor is required.
    fn find_value(
        &self,
        id: &Id,
        expected_seq: i32,
        option: Option<LookupOption>,
    ) -> impl Future<Output = Result<Option<Value>, Self::Error>> + Send;

    /// Looks for the requested positive number of peers. Use `-1` for any sequence.
    fn find_peer(
        &self,
        id: &Id,
        expected_seq: i32,
        expected_count: usize,
        option: Option<LookupOption>,
    ) -> impl Future<Output = Result<Vec<PeerInfo>, Self::Error>> + Send;

    /// Stores a value. Use `-1` when no write precondition is required.
    fn store_value(
        &self,
        value: &Value,
        expected_seq: i32,
        persistent: bool,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Announces a peer. Use `-1` when no write precondition is required.
    fn announce_peer(
        &self,
        peer: &PeerInfo,
        expected_seq: i32,
        persistent: bool,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Subscribes to validated value updates newer than `known_seq`. Use `-1` for an initial snapshot.
    ///
    /// The listener receives updates and watcher counts. Call [Subscription::cancel] to unsubscribe.
    fn subscribe_value(
        &self,
        id: &Id,
        known_seq: i32,
        listener: impl SubscriptionListener<Value> + 'static,
    ) -> impl Future<Output = Result<Self::Subscription, Self::Error>> + Send;

    /// Subscribes to current, new, and updated peer records under an identity.
    ///
    /// The listener receives updates and watcher counts. Call [Subscription::cancel] to unsubscribe.
    fn subscribe_peer(
        &self,
        id: &Id,
        listener: impl SubscriptionListener<PeerInfo> + 'static,
    ) -> impl Future<Output = Result<Self::Subscription, Self::Error>> + Send;

    /// Reads a value from the node's storage.
    fn get_value(&self, id: &Id) -> impl Future<Output = Result<Option<Value>, Self::Error>> + Send;

    /// Removes a value from the node's storage and returns whether it was present.
    fn remove_value(&self, id: &Id) -> impl Future<Output = Result<bool, Self::Error>> + Send;

    /// Reads all stored peers under an identity.
    fn get_peers(&self, id: &Id) -> impl Future<Output = Result<Vec<PeerInfo>, Self::Error>> + Send;

    /// Reads one stored peer by identity and fingerprint.
    fn get_peer(
        &self,
        id: &Id,
        fingerprint: u64,
    ) -> impl Future<Output = Result<Option<PeerInfo>, Self::Error>> + Send;

    /// Removes all peers under an identity and returns whether any were present.
    fn remove_peers(&self, id: &Id) -> impl Future<Output = Result<bool, Self::Error>> + Send;

    /// Removes a peer by identity and fingerprint and returns whether it was present.
    fn remove_peer(
        &self,
        id: &Id,
        fingerprint: u64,
    ) -> impl Future<Output = Result<bool, Self::Error>> + Send;
}
