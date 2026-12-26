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

use std::{
    fmt,
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
};

use reqwest::Method;
use serde::Deserialize;
use serde_json::{json, Value};
use url::Url;

use boson_api::{signature::KeyPair, Id};

use crate::{AuthSession, Error, LinkedIdentity, OAuthOptions, Result};

const API_PREFIX: &str = "api/v1/auth";

pub struct OAuthClient {
    client: reqwest::Client,
    base_url: Url,
    session_token: Mutex<String>,
    closed: AtomicBool,
}

impl fmt::Debug for OAuthClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthClient")
            .field("base_url", &self.base_url)
            .field("is_closed", &self.is_closed())
            .finish()
    }
}

impl OAuthClient {
    pub fn new(options: OAuthOptions) -> Result<Self> {
        if options.session_token().trim().is_empty() {
            return Err(Error::invalid_input("sessionToken must be set"));
        }
        let mut base_url = options.director_url().clone();
        let path = base_url.path().trim_end_matches('/');
        let path = if path.ends_with(API_PREFIX) {
            format!("{path}/")
        } else {
            format!("{path}/{API_PREFIX}/")
        };
        base_url.set_path(&path);
        base_url.set_query(None);
        base_url.set_fragment(None);

        let mut builder = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none());
        if options.is_insecure() {
            builder = builder.danger_accept_invalid_certs(true);
        } else if let Some(node_id) = options.node_id() {
            let tls = boson_http::tls::client_config(node_id)
                .map_err(|error| Error::network(format!("TLS setup failed: {error}")))?;
            builder = builder.tls_backend_preconfigured(tls);
        }
        let client = builder.build()?;

        Ok(Self {
            client,
            base_url,
            session_token: Mutex::new(options.session_token().to_owned()),
            closed: AtomicBool::new(false),
        })
    }

    pub fn get_director_url(&self) -> &Url {
        &self.base_url
    }

    pub fn director_url(&self) -> &Url {
        &self.base_url
    }

    pub fn get_session_token(&self) -> String {
        self.session_token
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    pub fn session_token(&self) -> String {
        self.get_session_token()
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }

    fn set_session_token(&self, token: String) {
        if let Ok(mut guard) = self.session_token.lock() {
            *guard = token;
        }
    }

    fn check_open(&self) -> Result<()> {
        if self.is_closed() {
            Err(Error::invalid_state("OAuth client is closed"))
        } else {
            Ok(())
        }
    }

    fn url(&self, path: &str) -> Result<Url> {
        self.base_url
            .join(path.trim_start_matches('/'))
            .map_err(|error| Error::network(error.to_string()))
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<reqwest::Response> {
        self.check_open()?;
        let token = self.get_session_token();
        let mut request = self
            .client
            .request(method, self.url(path)?)
            .bearer_auth(token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await?;
        if response.status().is_success() {
            Ok(response)
        } else {
            let status = response.status().as_u16();
            let text = response.text().await.unwrap_or_default();
            let message = parse_error_message(&text);
            Err(response_error(status, message))
        }
    }

    pub async fn get_session(&self) -> Result<AuthSession> {
        let response = self.request(Method::GET, "me", None).await?;
        response
            .json::<AuthSession>()
            .await
            .map_err(|error| Error::malformed(error.to_string()))
    }

    pub async fn bind_user_identity(
        &self,
        user_key: &KeyPair,
        passphrase: Option<&str>,
    ) -> Result<Id> {
        let nonce_response = self
            .request(Method::GET, "user-identity/nonce", None)
            .await?;
        let nonce_value: Value = nonce_response
            .json()
            .await
            .map_err(|error| Error::malformed(error.to_string()))?;
        let nonce_text = nonce_value
            .get("nonce")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::malformed("missing 'nonce'"))?;
        let nonce = bs58::decode(nonce_text)
            .into_vec()
            .map_err(|error| Error::malformed(format!("invalid nonce: {error}")))?;
        let signature = user_key.private_key().sign(&nonce)?;
        let mut body = json!({
            "publicKey": bs58::encode(user_key.public_key().as_bytes()).into_string(),
            "signature": bs58::encode(signature).into_string(),
        });
        if let Some(passphrase) = passphrase {
            body["passphrase"] = json!(passphrase);
        }
        let response = self
            .request(Method::PUT, "user-identity", Some(body))
            .await?;
        let value: Value = response
            .json()
            .await
            .map_err(|error| Error::malformed(error.to_string()))?;
        let user_id = value
            .get("userId")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::malformed("missing 'userId'"))?
            .parse::<Id>()
            .map_err(|error| Error::malformed(format!("invalid userId: {error}")))?;
        let token = value
            .get("token")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::malformed("missing 'token'"))?
            .to_owned();
        self.set_session_token(token);
        Ok(user_id)
    }

    pub async fn refresh(&self) -> Result<String> {
        let response = self.request(Method::POST, "refresh", None).await?;
        let value: Value = response
            .json()
            .await
            .map_err(|error| Error::malformed(error.to_string()))?;
        let token = value
            .get("token")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::malformed("missing 'token'"))?
            .to_owned();
        self.set_session_token(token.clone());
        Ok(token)
    }

    pub async fn list_identities(&self) -> Result<Vec<LinkedIdentity>> {
        let response = self.request(Method::GET, "identities", None).await?;
        #[derive(Deserialize)]
        struct Identities {
            #[serde(default)]
            identities: Vec<LinkedIdentity>,
        }
        let identities: Identities = response
            .json()
            .await
            .map_err(|error| Error::malformed(error.to_string()))?;
        Ok(identities.identities)
    }

    pub async fn disconnect_identity(
        &self,
        session_id: &Id,
        passphrase: Option<&str>,
    ) -> Result<()> {
        let mut body = serde_json::Map::new();
        if let Some(passphrase) = passphrase {
            body.insert("passphrase".to_owned(), json!(passphrase));
        }
        self.request(
            Method::POST,
            &format!("identities/{}/disconnect", session_id.to_base58()),
            Some(Value::Object(body)),
        )
        .await?;
        Ok(())
    }

    pub async fn sign_out(&self) -> Result<()> {
        self.request(Method::DELETE, "session", None).await?;
        Ok(())
    }
}

/// Java-compatible name for [`OAuthClient`].
pub type DirectorOAuth = OAuthClient;

fn parse_error_message(text: &str) -> String {
    let trimmed = text.trim();
    let Ok(value) = serde_json::from_str::<Value>(trimmed) else {
        return trimmed.to_owned();
    };
    if let Some(message) = value.get("message").and_then(Value::as_str) {
        return message.to_owned();
    }
    if let Some(error) = value.get("error").and_then(Value::as_str) {
        return error.to_owned();
    }
    trimmed.to_owned()
}

fn response_error(status: u16, message: String) -> Error {
    match status {
        400 => Error::InvalidRequest(message),
        401 => Error::Unauthorized(message),
        403 => Error::Forbidden(message),
        404 => Error::NotFound(message),
        406 => Error::NotEnabled { status, message },
        409 => Error::Conflict(message),
        412 => Error::ProfileChanged(message),
        428 => Error::PassphraseRequired(message),
        429 => Error::RateLimited(message),
        503 => Error::ServiceBusy(message),
        _ => Error::Server { status, message },
    }
}
