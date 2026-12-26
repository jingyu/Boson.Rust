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

//! Error type returned by `boson-active-proxy-client` operations.

use std::{borrow::Cow, fmt};

/// Result alias for ActiveProxy client operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Error returned by ActiveProxy configuration, connection, and relay operations.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// Caller supplied invalid configuration, address, or option values.
    InvalidInput(Cow<'static, str>),
    /// ActiveProxy client, session, or verticle violated a required state.
    InvalidState(Cow<'static, str>),
    /// Network resolution or connectivity failure.
    Network(Cow<'static, str>),
    /// ActiveProxy server rejected the connection or violated protocol rules.
    Protocol(Cow<'static, str>),
    /// Received packet was truncated, malformed, or failed decryption.
    Malformed(Cow<'static, str>),
    /// Underlying `boson-api` identity or timer operation failed.
    Api(boson_api::ApiError),
    /// Underlying `boson-api` node operation failed (for example, inside an announce handler).
    Node(boson_api::NodeError),
    /// Underlying cryptographic operation failed.
    Crypto(boson_crypto::Error),
    /// Socket or filesystem I/O failed.
    Io(std::io::Error),
    /// YAML configuration parsing failed.
    Yaml(serde_yaml::Error),
    /// Custom error returned by a user-supplied [`crate::AnnouncePeerHandler`].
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

    /// Creates an [`Error::Network`] with a static or owned message.
    pub fn network(message: impl Into<Cow<'static, str>>) -> Self {
        Self::Network(message.into())
    }

    /// Creates an [`Error::Protocol`] with a static or owned message.
    pub fn protocol(message: impl Into<Cow<'static, str>>) -> Self {
        Self::Protocol(message.into())
    }

    /// Creates an [`Error::Malformed`] with a static or owned message.
    pub fn malformed(message: impl Into<Cow<'static, str>>) -> Self {
        Self::Malformed(message.into())
    }

    /// Wraps a custom error in [`Error::Other`].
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

impl From<serde_yaml::Error> for Error {
    fn from(error: serde_yaml::Error) -> Self {
        Self::Yaml(error)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(msg) => f.write_str(msg),
            Self::InvalidState(msg) => f.write_str(msg),
            Self::Network(msg) => f.write_str(msg),
            Self::Protocol(msg) => f.write_str(msg),
            Self::Malformed(msg) => f.write_str(msg),
            Self::Api(err) => fmt::Display::fmt(err, f),
            Self::Node(err) => fmt::Display::fmt(err, f),
            Self::Crypto(err) => fmt::Display::fmt(err, f),
            Self::Io(err) => fmt::Display::fmt(err, f),
            Self::Yaml(err) => write!(f, "invalid active proxy YAML format: {err}"),
            Self::Other(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Api(err) => Some(err),
            Self::Node(err) => Some(err),
            Self::Crypto(err) => Some(err),
            Self::Io(err) => Some(err),
            Self::Yaml(err) => Some(err),
            Self::Other(err) => Some(err.as_ref()),
            _ => None,
        }
    }
}
