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

//! Error type returned by `boson-dht` operations.

use std::{borrow::Cow, fmt};

use boson_api::{ApiError, NodeError, NodeErrorKind};

/// Result alias for `boson-dht` operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Error returned by `boson-dht` configuration, storage, RPC, and [`crate::KadNode`] operations.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// Caller supplied an invalid configuration option or argument.
    InvalidInput(Cow<'static, str>),
    /// DHT component violated a required lifecycle or channel state.
    InvalidState(Cow<'static, str>),
    /// Attempted to replace an immutable value with a mutable one, or vice versa.
    ImmutableSubstitution,
    /// Caller is not the owner of the existing value or peer record.
    NotOwner,
    /// Stored record sequence number did not match the caller's expected sequence number.
    SeqNotExpected,
    /// Candidate record sequence number was smaller than the stored sequence number.
    SeqNotMonotonic,
    /// Operation is not supported by [`crate::KadNode`].
    Unsupported(Cow<'static, str>),
    /// UDP socket or network operation failed.
    Network(Cow<'static, str>),
    /// DHT wire protocol message was malformed or violated protocol rules.
    Protocol(Cow<'static, str>),
    /// Local SQLite storage operation failed.
    Storage(Cow<'static, str>),
    /// Underlying `boson-api` identity or timer operation failed.
    Api(ApiError),
    /// Underlying cryptographic operation failed.
    Crypto(boson_crypto::Error),
    /// Filesystem or OS I/O operation failed.
    Io(std::io::Error),
    /// CBOR encoding or decoding failed.
    Cbor(serde_cbor::Error),
    /// YAML configuration parsing failed.
    Yaml(serde_yaml::Error),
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

    /// Creates an [`Error::Unsupported`] with a static or owned message.
    pub fn unsupported(message: impl Into<Cow<'static, str>>) -> Self {
        Self::Unsupported(message.into())
    }

    /// Creates an [`Error::Network`] with a static or owned message.
    pub fn network(message: impl Into<Cow<'static, str>>) -> Self {
        Self::Network(message.into())
    }

    /// Creates an [`Error::Protocol`] with a static or owned message.
    pub fn protocol(message: impl Into<Cow<'static, str>>) -> Self {
        Self::Protocol(message.into())
    }

    /// Creates an [`Error::Storage`] with a static or owned message.
    pub fn storage(message: impl Into<Cow<'static, str>>) -> Self {
        Self::Storage(message.into())
    }
}

impl From<ApiError> for Error {
    fn from(error: ApiError) -> Self {
        Self::Api(error)
    }
}

impl From<boson_crypto::Error> for Error {
    fn from(error: boson_crypto::Error) -> Self {
        Self::Crypto(error)
    }
}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<serde_cbor::Error> for Error {
    fn from(error: serde_cbor::Error) -> Self {
        Self::Cbor(error)
    }
}

impl From<serde_yaml::Error> for Error {
    fn from(error: serde_yaml::Error) -> Self {
        Self::Yaml(error)
    }
}

impl From<Error> for NodeError {
    fn from(error: Error) -> Self {
        let kind = match &error {
            Error::InvalidInput(_) | Error::Yaml(_) => NodeErrorKind::InvalidInput,
            Error::InvalidState(_) => NodeErrorKind::Other,
            Error::ImmutableSubstitution | Error::SeqNotExpected | Error::SeqNotMonotonic => {
                NodeErrorKind::PreconditionFailed
            }
            Error::NotOwner => NodeErrorKind::Forbidden,
            Error::Unsupported(_) => NodeErrorKind::Unsupported,
            Error::Network(_) => NodeErrorKind::Network,
            Error::Protocol(_) | Error::Cbor(_) => NodeErrorKind::Protocol,
            Error::Storage(_) | Error::Io(_) => NodeErrorKind::Storage,
            Error::Api(api_err) => match api_err {
                ApiError::InvalidInput(_)
                | ApiError::InvalidState(_)
                | ApiError::BufferTooSmall { .. }
                | ApiError::DuplicateNonce
                | ApiError::InvalidSignature(_) => NodeErrorKind::InvalidInput,
                ApiError::Crypto(crypto_err) => crypto_error_kind(crypto_err),
                ApiError::Json(_) => NodeErrorKind::Protocol,
                _ => NodeErrorKind::Other,
            },
            Error::Crypto(crypto_err) => crypto_error_kind(crypto_err),
        };
        NodeError::new(kind, error)
    }
}

fn crypto_error_kind(error: &boson_crypto::Error) -> NodeErrorKind {
    match error {
        boson_crypto::Error::InvalidLength { .. }
        | boson_crypto::Error::InvalidLengthRange { .. }
        | boson_crypto::Error::BufferTooSmall { .. }
        | boson_crypto::Error::LengthOverflow
        | boson_crypto::Error::InvalidEncoding(_)
        | boson_crypto::Error::InvalidInput(_)
        | boson_crypto::Error::KeyMismatch => NodeErrorKind::InvalidInput,
        _ => NodeErrorKind::Other,
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(msg) => f.write_str(msg),
            Self::InvalidState(msg) => f.write_str(msg),
            Self::ImmutableSubstitution => f.write_str("Cannot substitute immutable value"),
            Self::NotOwner => f.write_str("Not owner of the record"),
            Self::SeqNotExpected => f.write_str("sequence number not expected"),
            Self::SeqNotMonotonic => f.write_str("Sequence number not monotonic"),
            Self::Unsupported(msg) => f.write_str(msg),
            Self::Network(msg) => f.write_str(msg),
            Self::Protocol(msg) => f.write_str(msg),
            Self::Storage(msg) => f.write_str(msg),
            Self::Api(err) => fmt::Display::fmt(err, f),
            Self::Crypto(err) => fmt::Display::fmt(err, f),
            Self::Io(err) => fmt::Display::fmt(err, f),
            Self::Cbor(err) => write!(f, "CBOR error: {err}"),
            Self::Yaml(err) => write!(f, "invalid YAML format: {err}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Api(err) => Some(err),
            Self::Crypto(err) => Some(err),
            Self::Io(err) => Some(err),
            Self::Cbor(err) => Some(err),
            Self::Yaml(err) => Some(err),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;

    use super::*;

    #[test]
    fn dht_error_maps_to_node_error_kind_and_preserves_source() {
        let precondition = NodeError::from(Error::SeqNotExpected);
        assert_eq!(precondition.kind(), NodeErrorKind::PreconditionFailed);
        assert!(matches!(
            precondition.downcast_ref::<Error>(),
            Some(Error::SeqNotExpected)
        ));

        let forbidden = NodeError::from(Error::NotOwner);
        assert_eq!(forbidden.kind(), NodeErrorKind::Forbidden);

        let storage = NodeError::from(Error::storage("sqlite busy"));
        assert_eq!(storage.kind(), NodeErrorKind::Storage);
        assert!(storage.source().is_some());

        let network = NodeError::from(Error::network("bind failed"));
        assert_eq!(network.kind(), NodeErrorKind::Network);

        let unsupported = NodeError::from(Error::unsupported("not implemented"));
        assert_eq!(unsupported.kind(), NodeErrorKind::Unsupported);
    }
}
