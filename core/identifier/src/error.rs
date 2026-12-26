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

//! Error type returned by `boson-identifier` operations.

use std::{borrow::Cow, fmt};

/// Result alias for `boson-identifier` operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Error returned by `boson-identifier` models, builders, resolvers, registries, and caches.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// Caller supplied an invalid argument, claim, property, or document structure.
    InvalidInput(Cow<'static, str>),
    /// Operation or object violated a required state or precondition.
    InvalidState(Cow<'static, str>),
    /// DID URL syntax, scheme, method, identifier, or path was invalid.
    InvalidDidUrl(Cow<'static, str>),
    /// Signature or proof was missing, malformed, or failed verification.
    InvalidSignature(Cow<'static, str>),
    /// Credential or verifiable credential is not yet valid (`validFrom` is in the future).
    NotYetValid,
    /// Credential or verifiable credential has expired (`validUntil` is in the past).
    Expired,
    /// Underlying `boson-api` identity or record operation failed.
    Api(boson_api::ApiError),
    /// Underlying DHT or gateway node operation failed.
    Node(boson_api::NodeError),
    /// JSON serialization or deserialization failed.
    Json(serde_json::Error),
    /// CBOR serialization or deserialization failed.
    Cbor(serde_cbor::Error),
    /// Filesystem I/O failed.
    Io(std::io::Error),
    /// Backend-specific error from a custom [`crate::Resolver`], [`crate::Registry`], or
    /// [`crate::ResolutionCache`] implementation.
    Other(Box<dyn std::error::Error + Send + Sync + 'static>),
}

impl Error {
    /// Creates an [`Error::InvalidInput`] with a static or owned message.
    pub fn invalid_input(message: impl Into<Cow<'static, str>>) -> Self {
        Self::InvalidInput(message.into())
    }

    /// Creates an [`Error::InvalidState`] with a static or owned message.
    pub fn invalid_state(message: impl Into<Cow<'static, str>>) -> Self {
        Self::InvalidState(message.into())
    }

    /// Creates an [`Error::InvalidDidUrl`] with a static or owned message.
    pub fn invalid_did_url(message: impl Into<Cow<'static, str>>) -> Self {
        Self::InvalidDidUrl(message.into())
    }

    /// Creates an [`Error::InvalidSignature`] with a static or owned message.
    pub fn invalid_signature(message: impl Into<Cow<'static, str>>) -> Self {
        Self::InvalidSignature(message.into())
    }

    /// Wraps a backend-specific error in [`Error::Other`].
    pub fn other(source: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self::Other(Box::new(source))
    }
}

impl From<boson_api::ApiError> for Error {
    fn from(error: boson_api::ApiError) -> Self {
        Self::Api(error)
    }
}

impl From<boson_api::NodeError> for Error {
    fn from(error: boson_api::NodeError) -> Self {
        Self::Node(error)
    }
}

impl From<serde_json::Error> for Error {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

impl From<serde_cbor::Error> for Error {
    fn from(error: serde_cbor::Error) -> Self {
        Self::Cbor(error)
    }
}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(msg) => f.write_str(msg),
            Self::InvalidState(msg) => f.write_str(msg),
            Self::InvalidDidUrl(msg) => f.write_str(msg),
            Self::InvalidSignature(msg) => f.write_str(msg),
            Self::NotYetValid => f.write_str("credential is not yet valid"),
            Self::Expired => f.write_str("credential has expired"),
            Self::Api(err) => fmt::Display::fmt(err, f),
            Self::Node(err) => fmt::Display::fmt(err, f),
            Self::Json(err) => write!(f, "JSON error: {err}"),
            Self::Cbor(err) => write!(f, "CBOR error: {err}"),
            Self::Io(err) => fmt::Display::fmt(err, f),
            Self::Other(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Api(err) => Some(err),
            Self::Node(err) => Some(err),
            Self::Json(err) => Some(err),
            Self::Cbor(err) => Some(err),
            Self::Io(err) => Some(err),
            Self::Other(err) => Some(err.as_ref()),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;

    use super::*;

    #[test]
    fn error_variants_format_and_preserve_sources() {
        assert_eq!(Error::NotYetValid.to_string(), "credential is not yet valid");
        assert_eq!(Error::Expired.to_string(), "credential has expired");
        assert!(Error::Expired.source().is_none());

        let api = Error::from(boson_api::ApiError::invalid_input("bad id"));
        assert!(matches!(api, Error::Api(_)));
        assert!(api.source().is_some());

        let node = Error::from(boson_api::NodeError::plain(
            boson_api::NodeErrorKind::NotRunning,
            "stopped",
        ));
        assert!(matches!(node, Error::Node(_)));
        assert!(node.source().is_some());

        let io = Error::from(std::io::Error::other("disk full"));
        assert!(matches!(io, Error::Io(_)));
        assert!(io.source().is_some());

        let other = Error::other(std::io::Error::other("custom backend"));
        assert_eq!(other.to_string(), "custom backend");
        assert!(other.source().is_some());
    }
}
