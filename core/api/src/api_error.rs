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

//! Error type returned by core `boson-api` types and [`crate::Identity`] operations.

use std::{borrow::Cow, fmt};

/// Result alias using [`ApiError`].
pub type ApiResult<T> = std::result::Result<T, ApiError>;

/// Error returned by core `boson-api` value types, builders, and [`crate::Identity`] operations.
#[derive(Debug)]
#[non_exhaustive]
pub enum ApiError {
    /// Caller supplied an invalid argument, encoding, length, or range.
    InvalidInput(Cow<'static, str>),
    /// Operation or builder violated a required object state or precondition.
    InvalidState(Cow<'static, str>),
    /// Caller-provided output buffer was smaller than required.
    BufferTooSmall {
        /// Minimum output buffer length in bytes.
        required: usize,
        /// Provided output buffer length in bytes.
        actual: usize,
    },
    /// Peer reused the immediately preceding nonce in a [`crate::CryptoContext`].
    DuplicateNonce,
    /// Record signature was missing, malformed, or failed verification.
    InvalidSignature(Cow<'static, str>),
    /// Underlying cryptographic operation failed.
    Crypto(boson_crypto::Error),
    /// JSON parsing or serialization failed.
    Json(serde_json::Error),
}

impl ApiError {
    /// Creates an [`ApiError::InvalidInput`] with a static or owned message.
    pub fn invalid_input(message: impl Into<Cow<'static, str>>) -> Self {
        Self::InvalidInput(message.into())
    }

    /// Creates an [`ApiError::InvalidState`] with a static or owned message.
    pub fn invalid_state(message: impl Into<Cow<'static, str>>) -> Self {
        Self::InvalidState(message.into())
    }

    /// Creates an [`ApiError::InvalidSignature`] with a static or owned message.
    pub fn invalid_signature(message: impl Into<Cow<'static, str>>) -> Self {
        Self::InvalidSignature(message.into())
    }
}

impl From<boson_crypto::Error> for ApiError {
    fn from(error: boson_crypto::Error) -> Self {
        Self::Crypto(error)
    }
}

impl From<serde_json::Error> for ApiError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(msg) => f.write_str(msg),
            Self::InvalidState(msg) => f.write_str(msg),
            Self::BufferTooSmall { required, actual } => write!(
                f,
                "output buffer too small: need {required} bytes, got {actual}"
            ),
            Self::DuplicateNonce => f.write_str("duplicate nonce"),
            Self::InvalidSignature(msg) => f.write_str(msg),
            Self::Crypto(err) => fmt::Display::fmt(err, f),
            Self::Json(err) => write!(f, "invalid JSON: {err}"),
        }
    }
}

impl std::error::Error for ApiError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Crypto(err) => Some(err),
            Self::Json(err) => Some(err),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;

    use super::*;

    #[test]
    fn api_error_preserves_variants_and_sources() {
        let input = ApiError::invalid_input("bad port");
        assert_eq!(input.to_string(), "bad port");
        assert!(input.source().is_none());

        let buf = ApiError::BufferTooSmall {
            required: 64,
            actual: 12,
        };
        assert_eq!(buf.to_string(), "output buffer too small: need 64 bytes, got 12");

        let crypto = ApiError::from(boson_crypto::Error::DecryptionFailed);
        assert!(matches!(
            crypto,
            ApiError::Crypto(boson_crypto::Error::DecryptionFailed)
        ));
        assert!(crypto.source().is_some());

        let json_err = serde_json::from_str::<serde_json::Value>("{").unwrap_err();
        let json = ApiError::from(json_err);
        assert!(matches!(json, ApiError::Json(_)));
        assert!(json.source().is_some());
    }
}
