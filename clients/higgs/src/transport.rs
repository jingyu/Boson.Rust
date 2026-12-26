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

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use boson_api::{CryptoIdentity, Id, Identity};
use reqwest::{
    Client, Method, RequestBuilder, Response, StatusCode,
    header::{ACCEPT, DATE},
};
use serde::de::DeserializeOwned;
use serde_cbor::Value as Cbor;
use serde_json::Value as JsonValue;
use tokio::time::{Instant, timeout};
use url::Url;

use crate::{HiggsError, Result};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(45);
const TOKEN_LIFETIME: Duration = Duration::from_secs(600);
const REFRESH_MARGIN: Duration = Duration::from_secs(60);
const BACKDATE_SECS: i128 = 60;
const MAX_CLOCK_SKEW_SECS: u128 = 30;

pub(crate) struct Transport {
    client: Client,
    base: Url,
    tokens: TokenSource,
}

impl Transport {
    pub(crate) fn new(
        base: Url,
        device: Arc<CryptoIdentity>,
        user_id: Id,
        peer_id: Id,
    ) -> Result<Self> {
        let mut builder = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CONNECT_TIMEOUT);
        if base.scheme() == "https" {
            let tls = boson_http::tls::client_config(&peer_id)
                .map_err(|error| HiggsError::Tls(Arc::new(error)))?;
            builder = builder.tls_backend_preconfigured(tls);
        }
        Ok(Self {
            client: builder.build()?,
            base,
            tokens: TokenSource {
                device,
                user_id,
                peer_id,
                state: Mutex::default(),
            },
        })
    }

    pub(crate) async fn request(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&JsonValue>,
    ) -> Result<Response> {
        let mut url = self.url(path);
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        self.authenticated(|| {
            let request = self
                .client
                .request(method.clone(), url.clone())
                .timeout(REQUEST_TIMEOUT);
            match body {
                Some(body) => request.json(body),
                None => request,
            }
        })
        .await
    }

    pub(crate) async fn open_events(&self, last_event_id: Option<&str>) -> Result<Response> {
        timeout(
            CONNECT_TIMEOUT,
            self.authenticated(|| {
                let request = self
                    .client
                    .get(self.url("subscriptions/events"))
                    .header(ACCEPT, "text/event-stream");
                match last_event_id {
                    Some(id) => request.header("Last-Event-ID", id),
                    None => request,
                }
            }),
        )
        .await
        .map_err(|_| HiggsError::Timeout)?
    }

    async fn authenticated(&self, request: impl Fn() -> RequestBuilder) -> Result<Response> {
        let token = self.tokens.token()?;
        let response = request().bearer_auth(&token).send().await?;
        if response.status() == StatusCode::UNAUTHORIZED {
            let date = response
                .headers()
                .get(DATE)
                .and_then(|value| value.to_str().ok())
                .and_then(|date| httpdate::parse_http_date(date).ok());
            if self.tokens.rejected(&token, date) {
                drop(response);
                let fresh = self.tokens.token()?;
                return Ok(request().bearer_auth(fresh).send().await?);
            }
        }
        Ok(response)
    }

    fn url(&self, path: &str) -> Url {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .expect("gateway URL has a hierarchical HTTP path")
            .extend(path.split('/'));
        url
    }
}

pub(crate) fn gateway_base(raw: &str) -> Result<Url> {
    let mut url =
        Url::parse(raw.trim()).map_err(|_| HiggsError::InvalidInput("invalid gateway URL"))?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(HiggsError::InvalidInput(
            "gateway URL must use HTTP or HTTPS",
        ));
    }
    url.set_query(None);
    url.set_fragment(None);
    let path = format!("{}/v1", url.path().trim_end_matches('/'));
    url.set_path(&path);
    Ok(url)
}

pub(crate) async fn expect_status(response: Response, expected: StatusCode) -> Result<Response> {
    if response.status() == expected {
        Ok(response)
    } else {
        Err(HiggsError::from_response(response).await)
    }
}

pub(crate) async fn json_body<T: DeserializeOwned>(response: Response) -> Result<T> {
    let bytes = response.bytes().await?;
    Ok(serde_json::from_slice(&bytes)?)
}

#[derive(Default)]
struct TokenState {
    current: Option<(String, Instant)>,
    skewed_token: Option<String>,
    clock_offset: i128,
}

struct TokenSource {
    device: Arc<CryptoIdentity>,
    user_id: Id,
    peer_id: Id,
    state: Mutex<TokenState>,
}

impl TokenSource {
    fn token(&self) -> Result<String> {
        let mut state = self.state.lock().unwrap();
        let now = Instant::now();
        if let Some((token, refresh_at)) = &state.current
            && now < *refresh_at
        {
            return Ok(token.clone());
        }

        let gateway_time = unix_seconds(SystemTime::now()) + state.clock_offset;
        let token = self.sign(gateway_time)?;
        state.current = Some((token.clone(), now + TOKEN_LIFETIME - REFRESH_MARGIN));
        Ok(token)
    }

    fn rejected(&self, token: &str, date: Option<SystemTime>) -> bool {
        let mut state = self.state.lock().unwrap();
        if state
            .current
            .as_ref()
            .is_some_and(|(current, _)| current == token)
        {
            state.current = None;
        }

        if let Some(date) = date {
            let offset = unix_seconds(date) - unix_seconds(SystemTime::now());
            if state.clock_offset.abs_diff(offset) > MAX_CLOCK_SKEW_SECS {
                state.clock_offset = offset;
                state.current = None;
                state.skewed_token = Some(token.to_owned());
                return true;
            }
        }
        state.skewed_token.as_deref() == Some(token)
    }

    fn sign(&self, now: i128) -> Result<String> {
        fn auth_err(error: impl std::error::Error + Send + Sync + 'static) -> HiggsError {
            HiggsError::Authentication(Arc::new(error))
        }
        let device_id = self.device.id();
        let issued_at = now - BACKDATE_SECS;
        let expiration = now + i128::from(TOKEN_LIFETIME.as_secs());
        let protected = serde_cbor::to_vec(&BTreeMap::from([(1, -8i64)])).map_err(auth_err)?;
        let payload = serde_cbor::to_vec(&BTreeMap::from([
            (1i64, Cbor::Bytes(device_id.as_bytes().to_vec())),
            (2, Cbor::Bytes(self.user_id.as_bytes().to_vec())),
            (3, Cbor::Bytes(self.peer_id.as_bytes().to_vec())),
            (4, Cbor::Integer(expiration)),
            (5, Cbor::Integer(issued_at)),
            (6, Cbor::Integer(issued_at)),
            (9, Cbor::Text("api:client".to_owned())),
            (12, Cbor::Bytes(device_id.as_bytes().to_vec())),
        ]))
        .map_err(auth_err)?;
        let signing_data = serde_cbor::to_vec(&Cbor::Array(vec![
            Cbor::Text("Signature1".to_owned()),
            Cbor::Bytes(protected.clone()),
            Cbor::Bytes(Vec::new()),
            Cbor::Bytes(payload.clone()),
        ]))
        .map_err(auth_err)?;
        let signature = self.device.sign(&signing_data).map_err(auth_err)?;

        let mut token = vec![0xd2];
        token.extend(
            serde_cbor::to_vec(&Cbor::Array(vec![
                Cbor::Bytes(protected),
                Cbor::Map(BTreeMap::new()),
                Cbor::Bytes(payload),
                Cbor::Bytes(signature),
            ]))
            .map_err(auth_err)?,
        );
        Ok(URL_SAFE_NO_PAD.encode(token))
    }
}

fn unix_seconds(time: SystemTime) -> i128 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(elapsed) => i128::from(elapsed.as_secs()),
        Err(error) => -i128::from(error.duration().as_secs()),
    }
}
