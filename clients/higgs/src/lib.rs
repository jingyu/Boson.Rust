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

//! A lightweight Boson node backed by the Web Gateway.
//!
//! Start the node on the caller's Tokio runtime before issuing requests. The
//! same runtime drives the device's event stream until the node is stopped.

mod codec;
mod error;
mod node;
mod sse;
mod subscriptions;
mod transport;

#[cfg(test)]
mod unitests;

pub use error::HiggsError;
pub use node::{GatewayInfo, HiggsNode, Options, PaginatedResult};
pub use subscriptions::HiggsSubscription;

/// The result of a Higgs operation.
pub type Result<T> = std::result::Result<T, HiggsError>;
