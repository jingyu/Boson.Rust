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

//! Value and peer subscriptions shared by Boson nodes.

use std::{convert::Infallible, future::Future};

use crate::Id;

/// Receives validated updates for a value or peer subscription.
///
/// A node calls the listener serially, including during registration. Callbacks run
/// on the node's worker and should hand off any slow work.
pub trait SubscriptionListener<T>: Send + Sync {
    /// Receives a newer value or a new or updated peer.
    fn on_update(&self, record: &T);

    /// Receives the number of DHT nodes watching the target.
    fn on_status_change(&self, _subscribed_nodes: usize) {}
}

impl<T, F> SubscriptionListener<T> for F
where
    F: Fn(&T) + Send + Sync,
{
    fn on_update(&self, record: &T) {
        self(record);
    }
}

/// A live registration for updates to a value or the peer records under an identity.
pub trait Subscription: Send + Sync {
    /// The subscribed identity.
    fn target(&self) -> &Id;

    /// The number of DHT nodes currently watching the target.
    fn subscribed_nodes(&self) -> usize;

    /// Whether this subscription has ended.
    fn is_cancelled(&self) -> bool;

    /// Cancels this subscription and waits for its local removal.
    ///
    /// No callback is delivered after this returns. Other subscribers remain active.
    fn cancel(&self) -> impl Future<Output = ()> + Send;
}

/// Lets nodes that cannot create subscriptions use an uninhabited handle type.
impl Subscription for Infallible {
    fn target(&self) -> &Id {
        match *self {}
    }

    fn subscribed_nodes(&self) -> usize {
        match *self {}
    }

    fn is_cancelled(&self) -> bool {
        match *self {}
    }

    async fn cancel(&self) {
        match *self {}
    }
}
