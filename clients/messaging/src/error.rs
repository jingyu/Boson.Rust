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

//! Error type returned by `boson-messaging-client` operations.

use std::{borrow::Cow, fmt};

use crate::internal::rpc::error::RPCError;

/// Result alias for messaging client operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Error returned by messaging client configuration, session, storage, and RPC operations.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// Caller supplied an invalid argument, option, URI, header, or identifier.
    InvalidInput(Cow<'static, str>),
    /// Messaging client, session, transport, or verticle violated a required state.
    InvalidState(Cow<'static, str>),
    /// Authentication, decryption, or signature verification failed.
    Authentication(Cow<'static, str>),
    /// Wire encoding, CBOR/JSON serialization, or message framing failed.
    Encoding(Cow<'static, str>),
    /// Local messaging database operation failed.
    Database(Cow<'static, str>),
    /// Remote messaging service returned an RPC error or an RPC call timed out.
    Rpc {
        /// Wire RPC error code.
        code: i32,
        /// Human-readable RPC error message.
        message: String,
        /// Optional diagnostic detail payload.
        data: Option<String>,
    },
    /// Underlying `boson-api` identity or cryptographic context operation failed.
    Api(boson_api::ApiError),
    /// Underlying cryptographic operation failed.
    Crypto(boson_crypto::Error),
    /// Filesystem or OS I/O failed.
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

    /// Creates an [`Error::Authentication`] with a static or owned message.
    pub fn authentication(message: impl Into<Cow<'static, str>>) -> Self {
        Self::Authentication(message.into())
    }

    /// Creates an [`Error::Encoding`] with a static or owned message.
    pub fn encoding(message: impl Into<Cow<'static, str>>) -> Self {
        Self::Encoding(message.into())
    }

    /// Creates an [`Error::Database`] with a static or owned message.
    pub fn database(message: impl Into<Cow<'static, str>>) -> Self {
        Self::Database(message.into())
    }

    /// Returns the wire RPC error code if this is an [`Error::Rpc`] variant.
    pub fn rpc_code(&self) -> Option<i32> {
        match self {
            Self::Rpc { code, .. } => Some(*code),
            _ => None,
        }
    }
}

impl From<RPCError> for Error {
    fn from(error: RPCError) -> Self {
        let code = error.code();
        let message = error.message().to_owned();
        let data = error.data().map(str::to_owned);
        Self::Rpc {
            code,
            message,
            data,
        }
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
            Self::Authentication(msg) => f.write_str(msg),
            Self::Encoding(msg) => f.write_str(msg),
            Self::Database(msg) => f.write_str(msg),
            Self::Rpc {
                code,
                message,
                data,
            } => {
                write!(f, "RPCError [code={code}, message={message}")?;
                if let Some(data) = data {
                    write!(f, ", data={data}")?;
                }
                write!(f, "]")
            }
            Self::Api(err) => fmt::Display::fmt(err, f),
            Self::Crypto(err) => fmt::Display::fmt(err, f),
            Self::Io(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Api(err) => Some(err),
            Self::Crypto(err) => Some(err),
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}
