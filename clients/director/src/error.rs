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

//! Error type returned by `boson-director-client` operations.

use std::{borrow::Cow, fmt};

/// Result alias for Director client operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Error returned by Director client, admin, guest, and OAuth operations.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// Caller supplied an invalid URL, option, code, or argument.
    InvalidInput(Cow<'static, str>),
    /// Client state or missing local key material prevented the operation.
    InvalidState(Cow<'static, str>),
    /// Director rejected the request as invalid (HTTP 400) or client validation failed.
    InvalidRequest(String),
    /// Director authentication failed (HTTP 401).
    Unauthorized(String),
    /// Director refused access (HTTP 403).
    Forbidden(String),
    /// Requested resource was not found (HTTP 404).
    NotFound(String),
    /// Feature or endpoint is not enabled on this Director (HTTP 406 / 501).
    NotEnabled {
        /// HTTP status code returned by the Director.
        status: u16,
        /// Server error message.
        message: String,
    },
    /// Enrollment or registration request expired (HTTP 408).
    RegistrationExpired(String),
    /// Request conflicted with existing server state (HTTP 409 / 410 / admin 412).
    Conflict(String),
    /// Profile revision precondition failed (HTTP 412).
    ProfileChanged(String),
    /// Enrollment or registration request was denied (HTTP 412).
    RegistrationDenied(String),
    /// Operation requires an account passphrase (HTTP 428).
    PassphraseRequired(String),
    /// Request was rate limited (HTTP 429).
    RateLimited(String),
    /// Director service is temporarily busy or unavailable (HTTP 503).
    ServiceBusy(String),
    /// Proof-of-work registration is disabled on this Director.
    RegistrationDisabled {
        /// HTTP status code returned by the Director.
        status: u16,
        /// Explanation message.
        message: String,
    },
    /// Unexpected HTTP error returned by the Director.
    Server {
        /// HTTP status code returned by the Director.
        status: u16,
        /// Server error message.
        message: String,
    },
    /// Response payload was malformed or missing required fields.
    Malformed(Cow<'static, str>),
    /// TLS setup or endpoint URL construction failed.
    Network(Cow<'static, str>),
    /// Underlying HTTP transport error.
    Http(reqwest::Error),
    /// Underlying `boson-api` identifier or key operation failed.
    Api(boson_api::ApiError),
    /// Underlying cryptographic operation failed.
    Crypto(boson_crypto::Error),
    /// CBOR token serialization failed.
    Cbor(serde_cbor::Error),
    /// JSON parsing or serialization failed.
    Json(serde_json::Error),
    /// Local file I/O failed.
    Io(std::io::Error),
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

    /// Creates an [`Error::Malformed`] with a static or owned message.
    pub fn malformed(message: impl Into<Cow<'static, str>>) -> Self {
        Self::Malformed(message.into())
    }

    /// Creates an [`Error::Network`] with a static or owned message.
    pub fn network(message: impl Into<Cow<'static, str>>) -> Self {
        Self::Network(message.into())
    }

    /// Returns the HTTP status code associated with a server error response, if any.
    pub fn status(&self) -> Option<u16> {
        Some(match self {
            Self::InvalidRequest(_) => 400,
            Self::Unauthorized(_) => 401,
            Self::Forbidden(_) => 403,
            Self::NotFound(_) => 404,
            Self::NotEnabled { status, .. } => *status,
            Self::RegistrationExpired(_) => 408,
            Self::Conflict(_) => 409,
            Self::ProfileChanged(_) | Self::RegistrationDenied(_) => 412,
            Self::PassphraseRequired(_) => 428,
            Self::RateLimited(_) => 429,
            Self::ServiceBusy(_) => 503,
            Self::RegistrationDisabled { status, .. } => *status,
            Self::Server { status, .. } => *status,
            _ => return None,
        })
    }
}

impl From<reqwest::Error> for Error {
    fn from(error: reqwest::Error) -> Self {
        Self::Http(error)
    }
}

impl From<boson_api::ApiError> for Error {
    fn from(error: boson_api::ApiError) -> Self {
        Self::Api(error)
    }
}

impl From<boson_crypto::Error> for Error {
    fn from(error: boson_crypto::Error) -> Self {
        Self::Crypto(error)
    }
}

impl From<serde_cbor::Error> for Error {
    fn from(error: serde_cbor::Error) -> Self {
        Self::Cbor(error)
    }
}

impl From<serde_json::Error> for Error {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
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
            Self::InvalidRequest(msg) => write!(f, "Invalid Director request: {msg}"),
            Self::Unauthorized(msg) => write!(f, "Director authentication failed: {msg}"),
            Self::Forbidden(msg) => write!(f, "Director access forbidden: {msg}"),
            Self::NotFound(msg) => write!(f, "Director resource not found: {msg}"),
            Self::NotEnabled { message, .. } => f.write_str(message),
            Self::RegistrationExpired(msg) => f.write_str(msg),
            Self::Conflict(msg) => write!(f, "Director request conflicts with existing state: {msg}"),
            Self::ProfileChanged(msg) => write!(f, "Director profile changed: {msg}"),
            Self::RegistrationDenied(msg) => f.write_str(msg),
            Self::PassphraseRequired(msg) => write!(f, "Director passphrase required: {msg}"),
            Self::RateLimited(msg) => write!(f, "Director rate limit exceeded: {msg}"),
            Self::ServiceBusy(msg) => write!(f, "Director service is busy: {msg}"),
            Self::RegistrationDisabled { message, .. } => {
                write!(f, "Director registration is disabled: {message}")
            }
            Self::Server { message, .. } => write!(f, "Director server error: {message}"),
            Self::Malformed(msg) => f.write_str(msg),
            Self::Network(msg) => f.write_str(msg),
            Self::Http(err) => fmt::Display::fmt(err, f),
            Self::Api(err) => fmt::Display::fmt(err, f),
            Self::Crypto(err) => fmt::Display::fmt(err, f),
            Self::Cbor(err) => write!(f, "CBOR error: {err}"),
            Self::Json(err) => write!(f, "JSON error: {err}"),
            Self::Io(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Http(err) => Some(err),
            Self::Api(err) => Some(err),
            Self::Crypto(err) => Some(err),
            Self::Cbor(err) => Some(err),
            Self::Json(err) => Some(err),
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}
