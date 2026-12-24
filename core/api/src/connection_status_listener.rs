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

//! Callbacks and registrations for DHT connection status changes.

use crate::{ConnectionStatus, Network};

/// Receives connection updates for the IPv4 or IPv6 DHT.
pub trait ConnectionStatusListener: Send + Sync {
    /// Called with the network and its new and previous connection states.
    fn status_changed(
        &self,
        _network: Network,
        _new_status: ConnectionStatus,
        _old_status: ConnectionStatus,
    ) {
    }

    /// Called when the network starts connecting.
    fn connecting(&self, _network: Network) {}

    /// Called when the network connects.
    fn connected(&self, _network: Network) {}

    /// Called when the network disconnects.
    fn disconnected(&self, _network: Network) {}
}

/// Owns one listener registration and detaches it when closed or dropped.
#[must_use = "keep the registration alive to receive callbacks"]
pub trait ListenerRegistration: Send + Sync {
    /// Detaches this registration. Repeated calls have no effect.
    fn close(&mut self);
}
