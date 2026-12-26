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

//! Standard error type returned by [`crate::Node`] operations.

use std::{borrow::Cow, fmt};

/// Coarse category of a [`NodeError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NodeErrorKind {
    /// Caller supplied an invalid argument or invalid DHT record.
    InvalidInput,
    /// Node is not currently running.
    NotRunning,
    /// Node is already running.
    AlreadyRunning,
    /// Operation is not supported by this node implementation.
    Unsupported,
    /// Write precondition failed (sequence conflict or mutable/immutable mismatch).
    PreconditionFailed,
    /// Authentication was refused.
    Unauthorized,
    /// Operation was forbidden (authorization, ownership, or quota refusal).
    Forbidden,
    /// Request was rate limited.
    RateLimited,
    /// Backend service is temporarily unavailable or overloaded.
    ServiceBusy,
    /// Operation timed out.
    Timeout,
    /// Network or transport failure.
    Network,
    /// Wire protocol or schema violation.
    Protocol,
    /// Local or persistent storage failure.
    Storage,
    /// Any other implementation-specific failure.
    Other,
}

impl fmt::Display for NodeErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidInput => "invalid input",
            Self::NotRunning => "node is not running",
            Self::AlreadyRunning => "node is already running",
            Self::Unsupported => "operation not supported",
            Self::PreconditionFailed => "precondition failed",
            Self::Unauthorized => "unauthorized",
            Self::Forbidden => "forbidden",
            Self::RateLimited => "rate limited",
            Self::ServiceBusy => "service unavailable",
            Self::Timeout => "operation timed out",
            Self::Network => "network error",
            Self::Protocol => "protocol error",
            Self::Storage => "storage error",
            Self::Other => "node error",
        })
    }
}

/// Standard error returned by [`crate::Node`] operations.
///
/// Carries a coarse [`NodeErrorKind`] for programmatic handling across node
/// implementations, an optional message, and an optional implementation-specific
/// source error accessible via [`std::error::Error::source`] and
/// [`NodeError::downcast_ref`].
#[derive(Debug)]
pub struct NodeError {
    kind: NodeErrorKind,
    message: Option<Cow<'static, str>>,
    source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
}

impl NodeError {
    /// Creates an error with a kind and message and no underlying source.
    pub fn plain(kind: NodeErrorKind, message: impl Into<Cow<'static, str>>) -> Self {
        Self {
            kind,
            message: Some(message.into()),
            source: None,
        }
    }

    /// Wraps an implementation-specific error under `kind`.
    pub fn new(
        kind: NodeErrorKind,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self {
            kind,
            message: None,
            source: Some(Box::new(source)),
        }
    }

    /// Wraps an already-boxed error under `kind` without double-boxing.
    pub fn from_boxed(
        kind: NodeErrorKind,
        source: Box<dyn std::error::Error + Send + Sync + 'static>,
    ) -> Self {
        Self {
            kind,
            message: None,
            source: Some(source),
        }
    }

    /// Wraps an implementation-specific error with an additional context message.
    pub fn with_source(
        kind: NodeErrorKind,
        message: impl Into<Cow<'static, str>>,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self {
            kind,
            message: Some(message.into()),
            source: Some(Box::new(source)),
        }
    }

    /// Returns the coarse error category.
    pub fn kind(&self) -> NodeErrorKind {
        self.kind
    }

    /// Returns the explicit message, if one was set.
    pub fn message(&self) -> Option<&str> {
        self.message.as_deref()
    }

    /// Downcasts the underlying implementation-specific source error to `E`, if present.
    pub fn downcast_ref<E: std::error::Error + 'static>(&self) -> Option<&E> {
        self.source.as_deref()?.downcast_ref()
    }

    /// Returns whether the underlying source error has concrete type `E`.
    pub fn is<E: std::error::Error + 'static>(&self) -> bool {
        self.downcast_ref::<E>().is_some()
    }
}

impl fmt::Display for NodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (&self.message, &self.source) {
            (Some(msg), Some(src)) => write!(f, "{msg}: {src}"),
            (Some(msg), None) => f.write_str(msg),
            (None, Some(src)) => fmt::Display::fmt(src, f),
            (None, None) => fmt::Display::fmt(&self.kind, f),
        }
    }
}

impl std::error::Error for NodeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|err| err as &(dyn std::error::Error + 'static))
    }
}

impl From<crate::ApiError> for NodeError {
    fn from(err: crate::ApiError) -> Self {
        let kind = match &err {
            crate::ApiError::InvalidInput(_)
            | crate::ApiError::InvalidState(_)
            | crate::ApiError::BufferTooSmall { .. }
            | crate::ApiError::DuplicateNonce
            | crate::ApiError::InvalidSignature(_) => NodeErrorKind::InvalidInput,
            crate::ApiError::Crypto(crypto_err) => match crypto_err {
                boson_crypto::Error::InvalidLength { .. }
                | boson_crypto::Error::InvalidLengthRange { .. }
                | boson_crypto::Error::BufferTooSmall { .. }
                | boson_crypto::Error::LengthOverflow
                | boson_crypto::Error::InvalidEncoding(_)
                | boson_crypto::Error::InvalidInput(_)
                | boson_crypto::Error::KeyMismatch => NodeErrorKind::InvalidInput,
                _ => NodeErrorKind::Other,
            },
            crate::ApiError::Json(_) => NodeErrorKind::Protocol,
        };
        NodeError::new(kind, err)
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;

    use super::*;

    #[derive(Debug)]
    struct SampleError(&'static str);

    impl fmt::Display for SampleError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(self.0)
        }
    }

    impl std::error::Error for SampleError {}

    #[test]
    fn plain_new_with_source_and_from_boxed_preserve_kind_message_and_source() {
        let plain = NodeError::plain(NodeErrorKind::NotRunning, "stopped");
        assert_eq!(plain.kind(), NodeErrorKind::NotRunning);
        assert_eq!(plain.message(), Some("stopped"));
        assert!(plain.source().is_none());
        assert_eq!(plain.to_string(), "stopped");

        let wrapped = NodeError::new(NodeErrorKind::Timeout, SampleError("timed out"));
        assert_eq!(wrapped.kind(), NodeErrorKind::Timeout);
        assert_eq!(wrapped.message(), None);
        assert_eq!(wrapped.to_string(), "timed out");
        assert!(wrapped.is::<SampleError>());
        assert_eq!(wrapped.downcast_ref::<SampleError>().unwrap().0, "timed out");
        assert!(wrapped.source().is_some());

        let with_ctx =
            NodeError::with_source(NodeErrorKind::Network, "dial failed", SampleError("reset"));
        assert_eq!(with_ctx.message(), Some("dial failed"));
        assert_eq!(with_ctx.to_string(), "dial failed: reset");
        assert!(with_ctx.is::<SampleError>());

        let boxed = NodeError::from_boxed(
            NodeErrorKind::Unsupported,
            Box::new(SampleError("not supported")),
        );
        assert_eq!(boxed.kind(), NodeErrorKind::Unsupported);
        assert!(boxed.is::<SampleError>());
        assert_eq!(boxed.to_string(), "not supported");

        let from_api = NodeError::from(crate::ApiError::invalid_input("bad id"));
        assert_eq!(from_api.kind(), NodeErrorKind::InvalidInput);
        assert!(from_api.is::<crate::ApiError>());
    }
}
