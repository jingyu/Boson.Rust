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

use std::{fmt, sync::Arc, time::Duration};

use boson_api::{NodeError, NodeErrorKind};
use reqwest::{Response, StatusCode, header::RETRY_AFTER};
use thiserror::Error;

/// A Web Gateway protocol, transport, or Higgs lifecycle error.
#[derive(Clone, Debug, Error)]
#[non_exhaustive]
pub enum HiggsError {
    /// The client received invalid configuration or an invalid operation argument.
    #[error("{0}")]
    InvalidInput(&'static str),
    /// The node has already been started.
    #[error("Higgs node is already running")]
    AlreadyRunning,
    /// The node must be started before use.
    #[error("Higgs node is not running")]
    NotRunning,
    /// The information endpoint reported a peer ID different from the configured peer.
    #[error("expected gateway peer {expected}, got {actual}")]
    GatewayMismatch {
        /// Configured peer ID.
        expected: boson_api::Id,
        /// Reported peer ID.
        actual: boson_api::Id,
    },
    /// The HTTPS client could not configure Boson's trust policy.
    #[error("gateway TLS configuration failed")]
    Tls(#[source] Arc<dyn std::error::Error + Send + Sync>),
    /// The device could not issue a bearer token.
    #[error("gateway authentication token could not be issued")]
    Authentication(#[source] Arc<dyn std::error::Error + Send + Sync>),
    /// The HTTP exchange failed.
    #[error("gateway request failed: {0}")]
    Transport(#[source] Arc<reqwest::Error>),
    /// An HTTP request timed out.
    #[error("gateway request timed out")]
    Timeout,
    /// A response body did not match the gateway schema.
    #[error("invalid gateway response: {0}")]
    Decode(#[source] Arc<serde_json::Error>),
    /// A well-formed response did not match the request or stream protocol.
    #[error("invalid gateway response: {0}")]
    Protocol(&'static str),
    /// The gateway rejected the request arguments.
    #[error("invalid gateway request{}", Detail(.0))]
    InvalidRequest(String),
    /// Device authentication failed.
    #[error("gateway authentication refused{}", Detail(.0))]
    Unauthorized(String),
    /// The gateway refused the operation.
    #[error("gateway operation forbidden{}", Detail(.0))]
    Forbidden(String),
    /// The requested record or stream was absent.
    #[error("gateway resource not found{}", Detail(.0))]
    NotFound(String),
    /// A write precondition failed.
    #[error("gateway precondition failed{}", Detail(.0))]
    PreconditionFailed(String),
    /// The gateway rate limited the request.
    #[error("gateway rate limited the request{}", Detail(.message))]
    RateLimited {
        /// Gateway response body.
        message: String,
        /// Gateway retry delay, if given.
        retry_after: Option<Duration>,
    },
    /// The gateway temporarily rejected the request.
    #[error("gateway service unavailable{}", Detail(.message))]
    ServiceBusy {
        /// Gateway response body.
        message: String,
        /// Gateway retry delay, if given.
        retry_after: Option<Duration>,
    },
    /// The gateway timed out waiting for its DHT operation.
    #[error("gateway reported a timeout{}", Detail(.0))]
    GatewayTimeout(String),
    /// The gateway returned another unexpected HTTP status.
    #[error("gateway returned HTTP {status}{}", Detail(.message))]
    Gateway {
        /// HTTP status.
        status: StatusCode,
        /// Gateway response body.
        message: String,
    },
    /// Another client took over this device's event stream.
    #[error("another client replaced this device's gateway subscription stream")]
    StreamReplaced,
    /// The subscription task failed while stopping.
    #[error("gateway subscription worker failed")]
    SubscriptionWorker(#[source] Arc<tokio::task::JoinError>),
}

struct Detail<'a>(&'a str);

impl fmt::Display for Detail<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.0.is_empty() {
            write!(f, ": {}", self.0)?;
        }
        Ok(())
    }
}

impl From<reqwest::Error> for HiggsError {
    fn from(error: reqwest::Error) -> Self {
        if error.is_timeout() {
            Self::Timeout
        } else {
            Self::Transport(Arc::new(error))
        }
    }
}

impl From<serde_json::Error> for HiggsError {
    fn from(error: serde_json::Error) -> Self {
        Self::Decode(Arc::new(error))
    }
}

impl From<HiggsError> for NodeError {
    fn from(error: HiggsError) -> Self {
        let kind = match &error {
            HiggsError::InvalidInput(_) | HiggsError::InvalidRequest(_) => {
                NodeErrorKind::InvalidInput
            }
            HiggsError::AlreadyRunning => NodeErrorKind::AlreadyRunning,
            HiggsError::NotRunning => NodeErrorKind::NotRunning,
            HiggsError::Unauthorized(_) | HiggsError::Authentication(_) => {
                NodeErrorKind::Unauthorized
            }
            HiggsError::Forbidden(_) => NodeErrorKind::Forbidden,
            HiggsError::PreconditionFailed(_) => NodeErrorKind::PreconditionFailed,
            HiggsError::RateLimited { .. } => NodeErrorKind::RateLimited,
            HiggsError::ServiceBusy { .. } => NodeErrorKind::ServiceBusy,
            HiggsError::Timeout | HiggsError::GatewayTimeout(_) => NodeErrorKind::Timeout,
            HiggsError::Tls(_) | HiggsError::Transport(_) => NodeErrorKind::Network,
            HiggsError::GatewayMismatch { .. }
            | HiggsError::Decode(_)
            | HiggsError::Protocol(_)
            | HiggsError::NotFound(_)
            | HiggsError::Gateway { .. }
            | HiggsError::StreamReplaced => NodeErrorKind::Protocol,
            HiggsError::SubscriptionWorker(_) => NodeErrorKind::Other,
        };
        NodeError::new(kind, error)
    }
}

impl HiggsError {
    /// HTTP status supplied by the gateway, if there was one.
    pub fn status(&self) -> Option<StatusCode> {
        Some(match self {
            Self::InvalidRequest(_) => StatusCode::BAD_REQUEST,
            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Self::Forbidden(_) => StatusCode::FORBIDDEN,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::PreconditionFailed(_) => StatusCode::PRECONDITION_FAILED,
            Self::RateLimited { .. } => StatusCode::TOO_MANY_REQUESTS,
            Self::ServiceBusy { .. } => StatusCode::SERVICE_UNAVAILABLE,
            Self::GatewayTimeout(_) => StatusCode::GATEWAY_TIMEOUT,
            Self::Gateway { status, .. } => *status,
            _ => return None,
        })
    }

    /// Retry delay requested by the gateway when rate limited or unavailable.
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            Self::RateLimited { retry_after, .. } | Self::ServiceBusy { retry_after, .. } => {
                *retry_after
            }
            _ => None,
        }
    }

    pub(crate) async fn from_response(response: Response) -> Self {
        let status = response.status();
        let retry_after = retry_after(&response);
        let message = response.text().await.unwrap_or_default().trim().to_owned();
        match status {
            StatusCode::BAD_REQUEST => Self::InvalidRequest(message),
            StatusCode::UNAUTHORIZED => Self::Unauthorized(message),
            StatusCode::FORBIDDEN => Self::Forbidden(message),
            StatusCode::NOT_FOUND => Self::NotFound(message),
            StatusCode::PRECONDITION_FAILED => Self::PreconditionFailed(message),
            StatusCode::TOO_MANY_REQUESTS => Self::RateLimited {
                message,
                retry_after,
            },
            StatusCode::SERVICE_UNAVAILABLE => Self::ServiceBusy {
                message,
                retry_after,
            },
            StatusCode::GATEWAY_TIMEOUT => Self::GatewayTimeout(message),
            _ => Self::Gateway { status, message },
        }
    }
}

pub(crate) fn retry_after(response: &Response) -> Option<Duration> {
    let seconds: u64 = response
        .headers()
        .get(RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse()
        .ok()?;
    (seconds > 0).then(|| Duration::from_secs(seconds))
}
