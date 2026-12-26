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

use reqwest::{self, Method, StatusCode};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Mutex,
};
use url::Url;

use boson_api::{cryptobox, signature, Id};
use boson_crypto::pow::registration::{self, Proof};

// Nonces the proof-of-work solver may try before it gives up, as the Java SDK's DirectorClient.
const MAX_POW_NONCES: u64 = 1_000_000;
use super::{
    base64url, sign_device_authorization, sign_nonce, Avatar, AvatarChange, AvatarRefresh, Device,
    Error, LinkedIdentity, NodeStatus, Options, PaginatedResult, PairingCode, Payment,
    PaymentTransaction, PendingDevice, Plan, Profile, ProfileUpdate, PublicProfile,
    RecoveryMethods, Result, SecurityEvent, SignInRequest, Subscription, SubscriptionOrder,
    UserPlan, UserRegistration,
};

const API_PREFIX: &str = "api/v1/client";
const AUTH_PREFIX: &str = "api/v1/auth";
const AUTH_NONCE_BYTES: usize = 32;
const SIGN_IN_TOKEN_LIFETIME_SECS: i128 = 5 * 60;
const SIGN_IN_TOKEN_BACKDATE_SECS: i128 = 60;

pub struct Client {
    client: reqwest::Client,
    base_url: Url,
    auth_base_url: Url,
    options: Options,
    device_id: Option<Id>,
    token: Mutex<Option<String>>,
    closed: AtomicBool,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("base_url", &self.base_url)
            .field("node_id", &self.options.node_id())
            .field("user_id", &self.options.user_id())
            .field("device_id", &self.device_id)
            .field("is_closed", &self.is_closed())
            .finish()
    }
}

impl Client {
    pub fn new(options: Options) -> Result<Self> {
        options.check_completeness()?;

        let base_url = api_base_url(options.director_url(), API_PREFIX);
        let auth_base_url = api_base_url(options.director_url(), AUTH_PREFIX);

        let mut b = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none());
        if options.is_insecure() {
            b = b.danger_accept_invalid_certs(true);
        } else if let Some(node_id) = options.node_id() {
            // CA-signed certificates are validated as usual either way; with the node id known, a
            // self-signed certificate proving that identity is accepted too.
            let tls = boson_http::tls::client_config(node_id)
                .map_err(|e| Error::network(format!("TLS setup failed: {e}")))?;
            b = b.tls_backend_preconfigured(tls);
        }
        let client = b.build()?;

        let device_id = options.device_id().cloned();
        Ok(Self {
            client,
            base_url,
            auth_base_url,
            options,
            device_id,
            token: Mutex::new(None),
            closed: AtomicBool::new(false),
        })
    }

    pub fn options(&self) -> &Options {
        &self.options
    }

    pub fn director_url(&self) -> &Url {
        &self.base_url
    }

    /// Java-compatible alias for [`Client::director_url`].
    pub fn get_director_url(&self) -> &Url {
        self.director_url()
    }

    pub fn node_id(&self) -> Option<&Id> {
        self.options.node_id()
    }

    pub fn user_id(&self) -> Option<&Id> {
        self.options.user_id()
    }

    /// Java-compatible alias for [`Client::user_id`].
    pub fn get_user_id(&self) -> Option<&Id> {
        self.user_id()
    }

    pub fn device_id(&self) -> Option<&Id> {
        self.options.device_id()
    }

    /// Java-compatible alias for [`Client::device_id`].
    pub fn get_device_id(&self) -> Option<&Id> {
        self.device_id()
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.clear_token();
    }

    fn get_token(&self) -> Option<String> {
        match self.token.lock() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    fn set_token(&self, token: Option<String>) {
        match self.token.lock() {
            Ok(mut guard) => *guard = token,
            Err(poisoned) => *poisoned.into_inner() = token,
        }
    }

    fn clear_token(&self) {
        self.set_token(None);
    }

    pub async fn fetch_node_id(&self) -> Result<Id> {
        self.check_open()?;
        let body: Value = self.http_get_json("id", false).await?;
        let node_id = body
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::malformed("missing 'id'"))?;
        let id = node_id
            .parse::<Id>()
            .map_err(|e| Error::malformed(format!("error parsing node id {e}")))?;
        Ok(id)
    }

    pub async fn fetch_node_status(&self) -> Result<NodeStatus> {
        self.check_open()?;
        self.http_get_json("node", false).await
    }

    /// Java-compatible alias for [`Client::fetch_node_id`].
    pub async fn get_node_id(&self) -> Result<Id> {
        self.fetch_node_id().await
    }

    /// Java-compatible alias for [`Client::fetch_node_status`].
    pub async fn get_node_status(&self) -> Result<NodeStatus> {
        self.fetch_node_status().await
    }

    pub async fn register_user(&self, registration: &UserRegistration) -> Result<()> {
        self.check_open()?;

        let Some(user_key) = self.options.user_key() else {
            return Err(Error::invalid_state("Registering a user needs the user key"));
        };

        let initial_device_key = if registration.has_initial_device() {
            let Some(key) = self.options.device_key() else {
                return Err(Error::invalid_state(
                    "Registering an initial device needs the device ID",
                ));
            };
            Some(key)
        } else {
            None
        };

        let node_id = match self.options.node_id() {
            Some(node_id) => node_id.clone(),
            _ => self.fetch_node_id().await?,
        };

        let challenge = self.fetch_challenge().await?;
        let challenge_key = user_key.clone();
        let challenge_nonce = challenge.nonce;
        let challenge_n = challenge.n;
        let challenge_k = challenge.k;
        let challenge_effort = challenge.effort;
        let solver_node_id = node_id.clone();
        let solution = tokio::task::spawn_blocking(move || {
            registration::solve(
                solver_node_id.as_bytes(),
                &challenge_key,
                challenge_n,
                challenge_k,
                challenge_effort,
                &challenge_nonce,
                MAX_POW_NONCES,
            )
            .map_err(|error| error.to_string())
        })
        .await
        .map_err(|error| Error::invalid_state(format!("Registration solver failed: {error}")))?
        .map_err(Error::invalid_state)?;

        self.submit_registration(
            registration,
            node_id,
            &user_key,
            initial_device_key,
            &challenge,
            solution,
        )
        .await
    }

    pub async fn register_device(
        &self,
        name: &str,
        app: &str,
        passphrase: Option<&str>,
    ) -> Result<()> {
        let Some(key) = self.options.device_key() else {
            return Err(Error::invalid_state(
                "No device key configured; pass a device key to register",
            ));
        };

        self.register_device_with_key(&key, name, app, passphrase)
            .await
    }

    pub async fn register_device_with_key(
        &self,
        key: &signature::KeyPair,
        name: &str,
        app: &str,
        passphrase: Option<&str>,
    ) -> Result<()> {
        self.check_open()?;
        self.check_identity()?;

        if name.trim().is_empty() || app.trim().is_empty() {
            return Err(Error::InvalidRequest(
                "Device name and app name cannot be empty".to_owned(),
            ));
        }

        let nonce = boson_api::random_array::<AUTH_NONCE_BYTES>();
        let device_id = Id::from(key.public_key());
        let device_sig = sign_nonce(key.private_key(), &nonce)?;
        let Some(user_key) = self.options.user_key() else {
            return Err(Error::invalid_state(
                "Registering a device needs the user's private key",
            ));
        };
        let user_sig = sign_device_authorization(user_key.private_key(), &device_id, &nonce)?;
        let mut body = json!({
            "deviceId": device_id,
            "deviceName": name,
            "appName": app,
            "nonce": base64url(&nonce),
            "deviceSig": device_sig,
            "userSig": user_sig,
        });
        if let Some(passphrase) = passphrase {
            if passphrase.is_empty() {
                return Err(Error::InvalidRequest("Passphrase cannot be empty".to_owned()));
            }
            body["passphrase"] = json!(passphrase);
        }

        self.http_call(Method::POST, "devices", Some(body), None, true)
            .await
            .map(|_| ())
    }

    pub async fn list_devices(&self) -> Result<Vec<Device>> {
        self.check_open()?;
        self.check_identity()?;

        self.http_get_json("devices", true).await
    }

    pub async fn remove_device(&self, device_id: &Id, passphrase: Option<&str>) -> Result<()> {
        self.check_open()?;
        self.check_identity()?;

        let mut body = json!({});
        if let Some(passphrase) = passphrase {
            if passphrase.is_empty() {
                return Err(Error::InvalidRequest("Passphrase cannot be empty".to_owned()));
            }
            body["passphrase"] = json!(passphrase);
        }
        self.http_call(
            Method::POST,
            &format!("devices/{}/remove", device_id.to_base58()),
            Some(body),
            None,
            true,
        )
        .await
        .map(|_| ())
    }

    pub async fn set_passphrase(&self, passphrase: &str) -> Result<()> {
        self.passphrase(Method::PUT, "passphrase", passphrase, None)
            .await
    }

    pub async fn update_passphrase(&self, current: &str, new: &str) -> Result<()> {
        self.passphrase(Method::PUT, "passphrase", new, Some(current))
            .await
    }

    pub async fn clear_passphrase(&self, current: &str) -> Result<()> {
        self.passphrase(Method::POST, "passphrase/clear", current, None)
            .await
    }

    pub async fn get_profile(&self) -> Result<Profile> {
        self.check_open()?;
        self.check_identity()?;

        self.http_get_json("profile", true).await
    }

    pub async fn update_profile(
        &self,
        update: &ProfileUpdate,
        passphrase: Option<&str>,
    ) -> Result<i64> {
        self.check_open()?;
        self.check_identity()?;

        if passphrase.map(|p| p.is_empty()).unwrap_or(false) {
            return Err(Error::InvalidRequest("Passphrase cannot be empty".to_owned()));
        }

        if update.is_empty() {
            return Err(Error::InvalidRequest(
                "The profile update changes nothing".to_owned(),
            ));
        }
        let mut body = Value::Object(update.fields());
        if let Some(passphrase) = passphrase {
            body["passphrase"] = json!(passphrase);
        }
        let headers = if let Some(revision) = update.revision() {
            vec![("If-Match".to_owned(), format!("\"{revision}\""))]
        } else {
            Vec::new()
        };

        let response = self
            .raw_with_headers(Method::PUT, "profile", Some(body), None, true, &headers)
            .await?;
        let response = self.check_response(response).await?;
        revision_from_response(response).await
    }

    pub async fn update_avatar(&self, image: &[u8], content_type: &str) -> Result<String> {
        self.check_open()?;
        self.check_identity()?;

        if image.is_empty() {
            return Err(Error::InvalidRequest("The avatar image is empty".to_owned()));
        }
        let content_type = avatar_content_type(content_type)?;
        let body = self
            .http_call(
                Method::PUT,
                "avatar",
                None,
                Some((image.to_vec(), content_type.to_owned())),
                true,
            )
            .await?;

        body.get("uri")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| Error::malformed("missing 'uri'"))
    }

    /// Uploads an avatar from a file, deriving the content type from the extension.
    ///
    /// Supported extensions are `.png`, `.jpg` and `.jpeg`, matching the Java client.
    pub async fn update_avatar_path<P: AsRef<Path>>(&self, file: P) -> Result<String> {
        let file = file.as_ref();
        let content_type = avatar_content_type_of(file)?;
        self.check_open()?;
        self.check_identity()?;
        let image = tokio::fs::read(file).await?;
        self.update_avatar(&image, content_type).await
    }

    /// Alias for [`Client::update_avatar_path`].
    pub async fn update_avatar_from_path<P: AsRef<Path>>(&self, file: P) -> Result<String> {
        self.update_avatar_path(file).await
    }

    pub async fn get_avatar(&self) -> Result<Option<Avatar>> {
        self.check_open()?;
        self.check_identity()?;
        self.fetch_avatar("avatar").await
    }

    pub async fn get_plan(&self) -> Result<UserPlan> {
        self.check_open()?;
        self.check_identity()?;

        let profile = self.get_profile().await?;
        let subscription_response = self
            .raw(Method::GET, "subscriptions/active", None, None, true)
            .await?;
        let subscription: Option<Subscription> = match subscription_response.status() {
            StatusCode::NO_CONTENT | StatusCode::NOT_FOUND => None,
            _ => {
                let response = self.check_response(subscription_response).await?;
                let subscription: Subscription = response
                    .json()
                    .await
                    .map_err(|e| Error::malformed(e.to_string()))?;
                Some(subscription)
            }
        };

        let plans: Vec<Plan> = self.http_get_json("plans", false).await?;
        let plan = plans.into_iter().find(|plan| {
            subscription
                .as_ref()
                .map_or(plan.name() == profile.plan_name(), |subscription| {
                    plan.id() == subscription.plan_id
                })
        });
        Ok(UserPlan {
            name: profile.plan_name().into(),
            plan,
            subscription,
        })
    }

    async fn passphrase(
        &self,
        method: Method,
        path: &str,
        passphrase: &str,
        current: Option<&str>,
    ) -> Result<()> {
        self.check_open()?;
        self.check_identity()?;

        if passphrase.is_empty() || current.is_some_and(str::is_empty) {
            return Err(Error::InvalidRequest("Passphrase cannot be empty".to_owned()));
        }

        let mut body = json!({"passphrase": passphrase});
        if let Some(current) = current {
            body["currentPassphrase"] = json!(current);
        }

        self.http_call(method, path, Some(body), None, true)
            .await
            .map(|_| ())
    }

    async fn fetch_challenge(&self) -> Result<Challenge> {
        let body = match self
            .http_call(Method::GET, "users/challenge", None, None, false)
            .await
        {
            Ok(body) => body,
            Err(Error::NotFound(_)) => {
                return Err(Error::RegistrationDisabled {
                    status: 404,
                    message: "This node does not accept proof-of-work registration; it registers users through OAuth only".to_owned(),
                });
            }
            Err(error) => return Err(error),
        };
        Challenge::parse(body)
    }

    async fn submit_registration(
        &self,
        registration: &UserRegistration,
        node_id: Id,
        user_key: &signature::KeyPair,
        initial_device_key: Option<&signature::KeyPair>,
        challenge: &Challenge,
        solution: Proof,
    ) -> Result<()> {
        let mut body = json!({
            "userId": Id::from(user_key.public_key()),
            "challenge": base64url(&challenge.token),
            "challengeSig": base64url(&challenge.signature),
            "powNonce": base64url(&solution.pow_nonce),
            "solution": solution.solution,
            "userSig": base64url(&solution.signature),
        });
        insert_optional_string(&mut body, "userName", registration.name());
        insert_optional_string(&mut body, "email", registration.email());
        insert_optional_string(&mut body, "bio", registration.bio());
        insert_optional_string(&mut body, "passphrase", registration.passphrase());

        let path = if let Some(device_key) = initial_device_key {
            body["deviceId"] = json!(Id::from(device_key.public_key()));
            body["deviceName"] = json!(registration.device_name());
            body["appName"] = json!(registration.app_name());
            body["deviceSig"] = json!(base64url(
                &registration::sign(
                    node_id.as_bytes(),
                    device_key,
                    &challenge.nonce,
                    &solution.pow_nonce,
                    challenge.effort,
                )
                .map_err(|error| Error::malformed(error.to_string()))?,
            ));
            "usersAndInitialDevice"
        } else {
            "users"
        };
        let token = self
            .http_call(Method::POST, path, Some(body), None, false)
            .await?
            .get("token")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| Error::malformed("missing 'token'"))?;
        self.set_token(Some(token));
        Ok(())
    }

    fn check_open(&self) -> Result<()> {
        if self.is_closed() {
            Err(Error::invalid_state("Client is closed"))
        } else {
            Ok(())
        }
    }
    fn check_identity(&self) -> Result<()> {
        if self.options.user_id().is_none() {
            Err(Error::invalid_state("This call needs a user identity"))
        } else {
            Ok(())
        }
    }

    /*
    async fn http_get(&self, path: &str, authenticated: bool) -> Result<Value> {
        self.http_call(Method::GET, path, None, None, authenticated)
            .await
    }*/

    async fn http_get_json<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        authenticated: bool,
    ) -> Result<T> {
        let response = self
            .raw(Method::GET, path, None, None, authenticated)
            .await?;
        self.check_response(response)
            .await?
            .json()
            .await
            .map_err(|e| Error::malformed(e.to_string()))
    }

    async fn http_call(
        &self,
        method: Method,
        path: &str,
        json: Option<Value>,
        binary: Option<(Vec<u8>, String)>,
        authenticated: bool,
    ) -> Result<Value> {
        let response = self.raw(method, path, json, binary, authenticated).await?;
        let response = self.check_response(response).await?;
        response
            .json()
            .await
            .map_err(|e| Error::malformed(e.to_string()))
    }
    async fn raw(
        &self,
        method: Method,
        path: &str,
        json: Option<Value>,
        binary: Option<(Vec<u8>, String)>,
        authenticated: bool,
    ) -> Result<reqwest::Response> {
        self.raw_with_headers(method, path, json, binary, authenticated, &[])
            .await
    }

    async fn raw_with_headers(
        &self,
        method: Method,
        path: &str,
        json: Option<Value>,
        binary: Option<(Vec<u8>, String)>,
        authenticated: bool,
        headers: &[(String, String)],
    ) -> Result<reqwest::Response> {
        if self.is_closed() {
            return Err(Error::invalid_state("Client is closed"));
        }
        let token = if authenticated {
            Some(self.access_token().await?)
        } else {
            None
        };
        let mut request = self.client.request(method, self.url(path)?);
        if let Some(token) = token.as_ref() {
            request = request.bearer_auth(token);
        }
        for (name, value) in headers {
            request = request.header(name, value);
        }
        if let Some(json) = json {
            request = request.json(&json);
        }
        if let Some((body, content_type)) = binary {
            request = request
                .header(reqwest::header::CONTENT_TYPE, content_type)
                .body(body);
        }
        let response = request.send().await?;
        if authenticated && response.status() == StatusCode::UNAUTHORIZED {
            self.clear_token();
            let err_text = response.text().await.unwrap_or_default();
            let err_msg = parse_error_message(&err_text);
            return Err(Error::Unauthorized(err_msg));
        }
        Ok(response)
    }
    async fn check_response(&self, response: reqwest::Response) -> Result<reqwest::Response> {
        if response.status().is_success() {
            Ok(response)
        } else {
            let status = response.status().as_u16();
            let text = response.text().await.unwrap_or_default();
            let message = parse_error_message(&text);
            Err(response_error(status, message))
        }
    }
    async fn access_token(&self) -> Result<String> {
        if let Some(token) = self.get_token() {
            return Ok(token);
        }

        self.check_identity()?;
        let node_id = match self.options.node_id() {
            Some(node_id) => *node_id,
            None => Box::pin(self.fetch_node_id()).await?,
        };
        let sign_in_token = self.sign_in_token(&node_id)?;
        let response = self
            .client
            .post(self.url("auth")?)
            .bearer_auth(sign_in_token)
            .send()
            .await?;
        let token = self
            .check_response(response)
            .await?
            .json::<Value>()
            .await
            .map_err(|e| Error::malformed(e.to_string()))?
            .get("token")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| Error::malformed("missing 'token'"))?;
        self.set_token(Some(token.clone()));
        Ok(token)
    }

    fn sign_in_token(&self, node_id: &Id) -> Result<String> {
        use serde_cbor::Value as Cbor;
        use std::{
            collections::BTreeMap,
            time::{SystemTime, UNIX_EPOCH},
        };

        let Some(user_id) = self.options.user_id() else {
            return Err(Error::invalid_state("This call needs a user identity"));
        };
        let Some(key) = self
            .options
            .user_key()
            .or_else(|| self.options.device_key())
        else {
            return Err(Error::invalid_state("This call needs a user identity"));
        };
        let issuer = Id::from(key.public_key());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| Error::invalid_state(format!("System clock error: {error}")))?;
        let issued_at = i128::from(now.as_secs()) - SIGN_IN_TOKEN_BACKDATE_SECS;
        let protected = serde_cbor::to_vec(&BTreeMap::from([(1, -8)]))?;
        // RFC 8392 claim labels, plus Boson's client_id (12) for device sign-in.
        let mut claims = BTreeMap::from([
            (1, Cbor::Bytes(issuer.as_bytes().to_vec())),
            (2, Cbor::Bytes(user_id.as_bytes().to_vec())),
            (3, Cbor::Bytes(node_id.as_bytes().to_vec())),
            (4, Cbor::Integer(issued_at + SIGN_IN_TOKEN_LIFETIME_SECS)),
            (5, Cbor::Integer(issued_at)),
            (6, Cbor::Integer(issued_at)),
            (7, Cbor::Bytes(boson_api::random_array::<16>().to_vec())),
            (9, Cbor::Text("api:client".into())),
        ]);
        if self.options.user_key().is_none() {
            claims.insert(12, Cbor::Bytes(issuer.as_bytes().to_vec()));
        }
        let payload = serde_cbor::to_vec(&claims)?;
        let signing_data = serde_cbor::to_vec(&Cbor::Array(vec![
            Cbor::Text("Signature1".into()),
            Cbor::Bytes(protected.clone()),
            Cbor::Bytes(Vec::new()),
            Cbor::Bytes(payload.clone()),
        ]))?;
        let signature = key.private_key().sign(&signing_data)?.to_vec();
        let mut token = vec![0xd2]; // COSE_Sign1 tag (18).
        token.extend(serde_cbor::to_vec(&Cbor::Array(vec![
            Cbor::Bytes(protected),
            Cbor::Map(BTreeMap::new()),
            Cbor::Bytes(payload),
            Cbor::Bytes(signature),
        ]))?);
        Ok(base64url(&token))
    }

    /// Returns a short-lived client access token signed by this client's identity and bound to the
    /// super node id. This is the self-issued CWT accepted by super-node services such as TURN.
    pub async fn get_access_token(&self) -> Result<String> {
        self.check_open()?;
        let node_id = match self.options.node_id() {
            Some(node_id) => *node_id,
            None => self.fetch_node_id().await?,
        };
        self.sign_in_token(&node_id)
    }

    /// Deactivates the user's account. The account must not be passphrase-protected unless a
    /// passphrase is supplied.
    pub async fn deactivate(&self, passphrase: Option<&str>) -> Result<()> {
        self.check_open()?;
        let mut body = serde_json::Map::new();
        if let Some(passphrase) = passphrase {
            body.insert("passphrase".to_owned(), json!(passphrase));
        }
        self.execute(Method::POST, "users/deactivate", Some(Value::Object(body)))
            .await
    }

    /// Gets one of the user's devices, or `None` when it does not exist.
    pub async fn get_device(&self, device_id: &Id) -> Result<Option<Device>> {
        self.check_open()?;
        self.get_optional(&format!("devices/{}", device_id.to_base58()))
            .await
    }

    /// Reads a pending device-registration request by its registration id or pairing code.
    pub async fn get_device_registration(
        &self,
        registration_id: impl AsRef<str>,
    ) -> Result<Option<PendingDevice>> {
        self.check_open()?;
        let registration_id = registration_id.as_ref();
        self.get_optional(&device_registration_path(registration_id))
            .await
    }

    /// Reads a pending device-registration request from the pairing code shown by the new device.
    pub async fn get_device_registration_by_code(
        &self,
        code: &PairingCode,
    ) -> Result<Option<PendingDevice>> {
        self.get_device_registration(code.registration_id()).await
    }

    /// Approves a pending device-registration request by registration id.
    pub async fn approve_device_registration(
        &self,
        registration_id: &str,
        passphrase: Option<&str>,
        admin: bool,
    ) -> Result<()> {
        self.approve_device_registration_inner(registration_id, None, passphrase, admin)
            .await
    }

    /// Approves a pending device-registration request using the pairing code so that, when the
    /// device asked for the user key, the key can be sealed to the pairing code.
    pub async fn approve_device_registration_by_code(
        &self,
        code: &PairingCode,
        passphrase: Option<&str>,
        admin: bool,
    ) -> Result<()> {
        self.approve_device_registration_inner(
            code.registration_id(),
            Some(code),
            passphrase,
            admin,
        )
        .await
    }

    /// Denies a pending device-registration request by registration id or pairing code.
    pub async fn deny_device_registration(&self, registration_id: impl AsRef<str>) -> Result<()> {
        self.check_open()?;
        self.execute(
            Method::PATCH,
            &device_registration_path(registration_id.as_ref()),
            Some(json!({ "approved": false })),
        )
        .await
    }

    /// Denies a pending device-registration request by its pairing code.
    pub async fn deny_device_registration_by_code(&self, code: &PairingCode) -> Result<()> {
        self.deny_device_registration(code.registration_id()).await
    }

    /// Renames one of the user's devices.
    pub async fn rename_device(&self, device_id: &Id, name: &str) -> Result<Device> {
        self.check_open()?;
        let response = self
            .raw(
                Method::PUT,
                &format!("devices/{}", device_id.to_base58()),
                Some(json!({ "name": name })),
                None,
                true,
            )
            .await?;
        let response = self.check_response(response).await?;
        response
            .json::<Device>()
            .await
            .map_err(|error| Error::malformed(error.to_string()))
    }

    /// Lists the account's security log, newest first.
    pub async fn list_security_events(&self) -> Result<Vec<SecurityEvent>> {
        self.get_list("security/events").await
    }

    /// Lists the newest `limit` events of the account's security log, from 1 to 200.
    pub async fn list_security_events_limit(&self, limit: u32) -> Result<Vec<SecurityEvent>> {
        if !(1..=200).contains(&limit) {
            return Err(Error::InvalidRequest("limit is from 1 to 200".to_owned()));
        }
        self.get_list(&format!("security/events?limit={limit}"))
            .await
    }

    pub async fn list_security_events_with_limit(&self, limit: u32) -> Result<Vec<SecurityEvent>> {
        self.list_security_events_limit(limit).await
    }

    /// Reads a pending "Sign in with Boson Identity" request.
    pub async fn get_sign_in_request(&self, request_id: &str) -> Result<Option<SignInRequest>> {
        self.check_open()?;
        self.get_optional(&format!("auth/requests/{request_id}"))
            .await
    }

    /// Approves a web page's sign-in request with the number the user picked.
    pub async fn approve_sign_in_request(&self, request_id: &str, number: u32) -> Result<()> {
        self.check_open()?;
        self.execute(
            Method::PATCH,
            &format!("auth/requests/{request_id}"),
            Some(json!({ "approved": true, "number": number })),
        )
        .await
    }

    /// Denies a web page's sign-in request.
    pub async fn deny_sign_in_request(&self, request_id: &str) -> Result<()> {
        self.check_open()?;
        self.execute(
            Method::PATCH,
            &format!("auth/requests/{request_id}"),
            Some(json!({ "approved": false })),
        )
        .await
    }

    /// Lists the OAuth sign-ins linked to the user's account.
    pub async fn list_linked_identities(&self) -> Result<Vec<LinkedIdentity>> {
        self.check_open()?;
        let response = self.auth_request(Method::GET, "identities", None).await?;
        let value: Value = response
            .json()
            .await
            .map_err(|error| Error::malformed(error.to_string()))?;
        let identities = value
            .get("identities")
            .cloned()
            .unwrap_or_else(|| json!([]));
        serde_json::from_value(identities).map_err(|error| Error::malformed(error.to_string()))
    }

    /// Unlinks one of the user's OAuth sign-ins.
    pub async fn disconnect_linked_identity(
        &self,
        session_id: &Id,
        passphrase: Option<&str>,
    ) -> Result<()> {
        self.check_open()?;
        let mut body = serde_json::Map::new();
        if let Some(passphrase) = passphrase {
            body.insert("passphrase".to_owned(), json!(passphrase));
        }
        self.auth_request(
            Method::POST,
            &format!("identities/{}/disconnect", session_id.to_base58()),
            Some(Value::Object(body)),
        )
        .await?;
        Ok(())
    }

    /// Makes new recovery codes for the account passphrase.
    pub async fn make_recovery_codes(&self, passphrase: &str) -> Result<Vec<String>> {
        self.check_open()?;
        if passphrase.is_empty() {
            return Err(Error::InvalidRequest("passphrase cannot be empty".to_owned()));
        }
        let response = self
            .raw(
                Method::POST,
                "passphrase/recovery-codes",
                Some(json!({ "passphrase": passphrase })),
                None,
                true,
            )
            .await?;
        let response = self.check_response(response).await?;
        let value: Value = response
            .json()
            .await
            .map_err(|error| Error::malformed(error.to_string()))?;
        let codes = value
            .get("recoveryCodes")
            .and_then(Value::as_array)
            .ok_or_else(|| Error::malformed("missing 'recoveryCodes'"))?;
        codes
            .iter()
            .map(|code| {
                code.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| Error::malformed("invalid recovery code"))
            })
            .collect()
    }

    /// Gets the ways the user could recover a forgotten passphrase.
    pub async fn get_recovery_methods(&self) -> Result<RecoveryMethods> {
        self.check_open()?;
        let response = self.raw(Method::GET, "me", None, None, true).await?;
        let response = self.check_response(response).await?;
        let value: Value = response
            .json()
            .await
            .map_err(|error| Error::malformed(error.to_string()))?;
        let methods = value
            .get("recoveryMethods")
            .and_then(Value::as_object)
            .ok_or_else(|| Error::malformed("missing 'recoveryMethods'"))?;
        let number = |name: &str| {
            methods
                .get(name)
                .and_then(Value::as_i64)
                .map(|value| value as i32)
                .unwrap_or(0)
        };
        Ok(RecoveryMethods::new(
            number("oauth"),
            number("passkeys"),
            number("recoveryCodes"),
        ))
    }

    /// Gets the public profile of any user, or `None` when no such user is known.
    pub async fn get_user_profile(&self, user_id: &Id) -> Result<Option<PublicProfile>> {
        self.check_open()?;
        self.get_optional(&format!("profile/{}", user_id.to_base58()))
            .await
    }

    /// Downloads the avatar of any user, or `None` when there is none or the user is unknown.
    pub async fn get_user_avatar(&self, user_id: &Id) -> Result<Option<Avatar>> {
        self.check_open()?;
        self.fetch_avatar(&format!("avatar/{}", user_id.to_base58()))
            .await
    }

    /// Checks the held copy of the user's avatar against the Director.
    pub async fn refresh_avatar(&self, held: &Avatar) -> Result<AvatarRefresh> {
        self.check_open()?;
        self.refresh_avatar_inner("avatar", held).await
    }

    /// Checks the held copy of another user's avatar against the Director.
    pub async fn refresh_user_avatar(&self, user_id: &Id, held: &Avatar) -> Result<AvatarRefresh> {
        self.check_open()?;
        self.refresh_avatar_inner(&format!("avatar/{}", user_id.to_base58()), held)
            .await
    }

    /// Uploads a new avatar, conditional on the profile revision when supplied.
    pub async fn change_avatar(
        &self,
        image: &[u8],
        content_type: &str,
        if_revision: Option<i64>,
    ) -> Result<AvatarChange> {
        self.check_open()?;
        self.check_identity()?;
        if image.is_empty() {
            return Err(Error::InvalidRequest("The avatar image is empty".to_owned()));
        }
        let content_type = avatar_content_type(content_type)?;
        let headers = if_revision
            .map(|revision| vec![("If-Match".to_owned(), format!("\"{revision}\""))])
            .unwrap_or_default();
        let response = self
            .raw_with_headers(
                Method::PUT,
                "avatar",
                None,
                Some((image.to_vec(), content_type.to_owned())),
                true,
                &headers,
            )
            .await?;
        let response = self.check_response(response).await?;
        let value: Value = response
            .json()
            .await
            .map_err(|error| Error::malformed(error.to_string()))?;
        let uri = value.get("uri").and_then(Value::as_str).map(str::to_owned);
        let revision = value
            .get("profileRevision")
            .and_then(Value::as_i64)
            .unwrap_or(-1);
        Ok(AvatarChange::new(uri, revision))
    }

    /// Removes the user's avatar, conditional on the profile revision when supplied.
    pub async fn remove_avatar(&self, if_revision: Option<i64>) -> Result<i64> {
        self.check_open()?;
        self.check_identity()?;
        let headers = if_revision
            .map(|revision| vec![("If-Match".to_owned(), format!("\"{revision}\""))])
            .unwrap_or_default();
        let response = self
            .raw_with_headers(Method::DELETE, "avatar", None, None, true, &headers)
            .await?;
        if response.status() == StatusCode::NOT_FOUND || response.status() == StatusCode::NO_CONTENT
        {
            return Ok(-1);
        }
        let response = self.check_response(response).await?;
        revision_from_response(response).await
    }

    /// Removes the user's avatar, tolerating a missing avatar.
    pub async fn remove_avatar_simple(&self) -> Result<()> {
        self.remove_avatar(None).await.map(|_| ())
    }

    pub async fn remove_avatar_unconditional(&self) -> Result<()> {
        self.remove_avatar_simple().await
    }

    /// Lists the plans the node offers.
    pub async fn get_plans(&self) -> Result<Vec<Plan>> {
        self.check_open()?;
        self.get_list_unauth("plans").await
    }

    /// Orders a subscription to a plan for a number of monthly billing cycles.
    pub async fn subscribe(&self, plan_id: i32, billing_cycles: i32) -> Result<SubscriptionOrder> {
        self.check_open()?;
        if plan_id <= 0 {
            return Err(Error::InvalidRequest("planId must be positive".to_owned()));
        }
        if billing_cycles <= 0 {
            return Err(Error::InvalidRequest(
                "billingCycles must be positive".to_owned(),
            ));
        }
        let response = self
            .raw(
                Method::POST,
                "subscriptions",
                Some(json!({ "planId": plan_id, "billingCycles": billing_cycles })),
                None,
                true,
            )
            .await?;
        let response = self.check_response(response).await?;
        response
            .json::<SubscriptionOrder>()
            .await
            .map_err(|error| Error::malformed(error.to_string()))
    }

    /// Lists the user's subscriptions, all on one page.
    pub async fn list_subscriptions(&self) -> Result<PaginatedResult<Subscription>> {
        self.fetch_page("subscriptions", 0, 0).await
    }

    /// Lists one page of the user's subscriptions.
    pub async fn list_subscriptions_page(
        &self,
        page: u64,
        page_size: u64,
    ) -> Result<PaginatedResult<Subscription>> {
        if page == 0 || page_size == 0 {
            return Err(Error::InvalidRequest(
                "page and pageSize must be positive".to_owned(),
            ));
        }
        self.fetch_page("subscriptions", page, page_size).await
    }

    /// Gets the user's active subscription, or `None` when there is none.
    pub async fn get_active_subscription(&self) -> Result<Option<Subscription>> {
        self.check_open()?;
        let response = self
            .raw(Method::GET, "subscriptions/active", None, None, true)
            .await?;
        if response.status() == StatusCode::NO_CONTENT || response.status() == StatusCode::NOT_FOUND
        {
            return Ok(None);
        }
        let response = self.check_response(response).await?;
        response
            .json::<Subscription>()
            .await
            .map(Some)
            .map_err(|error| Error::malformed(error.to_string()))
    }

    /// Gets one of the user's subscriptions.
    pub async fn get_subscription(&self, subscription_id: u64) -> Result<Option<Subscription>> {
        self.check_open()?;
        self.get_optional(&format!("subscriptions/{subscription_id}"))
            .await
    }

    /// Renews one of the user's subscriptions.
    pub async fn renew_subscription(
        &self,
        subscription_id: u64,
        billing_cycles: i32,
    ) -> Result<SubscriptionOrder> {
        self.check_open()?;
        if billing_cycles <= 0 {
            return Err(Error::InvalidRequest(
                "billingCycles must be positive".to_owned(),
            ));
        }
        let response = self
            .raw(
                Method::PUT,
                &format!("subscriptions/{subscription_id}"),
                Some(json!({ "intent": "renew", "billingCycles": billing_cycles })),
                None,
                true,
            )
            .await?;
        let response = self.check_response(response).await?;
        response
            .json::<SubscriptionOrder>()
            .await
            .map_err(|error| Error::malformed(error.to_string()))
    }

    /// Upgrades one of the user's subscriptions to another plan.
    pub async fn upgrade_subscription(
        &self,
        subscription_id: u64,
        plan_id: i32,
    ) -> Result<SubscriptionOrder> {
        self.check_open()?;
        if plan_id <= 0 {
            return Err(Error::InvalidRequest("planId must be positive".to_owned()));
        }
        let response = self
            .raw(
                Method::PUT,
                &format!("subscriptions/{subscription_id}"),
                Some(json!({ "intent": "upgrade", "newPlanId": plan_id })),
                None,
                true,
            )
            .await?;
        let response = self.check_response(response).await?;
        response
            .json::<SubscriptionOrder>()
            .await
            .map_err(|error| Error::malformed(error.to_string()))
    }

    /// Lists the user's payments, all on one page.
    pub async fn list_payments(&self) -> Result<PaginatedResult<Payment>> {
        self.fetch_page("payments", 0, 0).await
    }

    /// Lists one page of the user's payments.
    pub async fn list_payments_page(
        &self,
        page: u64,
        page_size: u64,
    ) -> Result<PaginatedResult<Payment>> {
        if page == 0 || page_size == 0 {
            return Err(Error::InvalidRequest(
                "page and pageSize must be positive".to_owned(),
            ));
        }
        self.fetch_page("payments", page, page_size).await
    }

    /// Gets one of the user's payments.
    pub async fn get_payment(&self, payment_id: u64) -> Result<Option<Payment>> {
        self.check_open()?;
        self.get_optional(&format!("payments/{payment_id}")).await
    }

    /// Submits the transaction that pays for one of the user's payments.
    pub async fn submit_payment(
        &self,
        payment_id: u64,
        transaction: &PaymentTransaction,
    ) -> Result<()> {
        self.check_open()?;
        self.execute(
            Method::PUT,
            &format!("payments/{payment_id}"),
            Some(transaction.fields()),
        )
        .await
    }

    /// Cancels one of the user's payments.
    pub async fn cancel_payment(&self, payment_id: u64) -> Result<()> {
        self.check_open()?;
        self.execute(Method::DELETE, &format!("payments/{payment_id}"), None)
            .await
    }

    async fn approve_device_registration_inner(
        &self,
        registration_id: &str,
        code: Option<&PairingCode>,
        passphrase: Option<&str>,
        admin: bool,
    ) -> Result<()> {
        self.check_open()?;
        let pending = self
            .get_device_registration(registration_id)
            .await?
            .ok_or_else(|| Error::NotFound("No such device registration request".to_owned()))?;
        let mut body = serde_json::Map::new();
        body.insert("approved".to_owned(), json!(true));

        if pending.wants_user_key() {
            let code = code.ok_or_else(|| {
                Error::invalid_state(
                    "This device asks for the user key: approve it with the pairing code it shows",
                )
            })?;
            let user_key = self.options.user_key().ok_or_else(|| {
                Error::invalid_state(
                    "This device asks for the user key, which this client does not have",
                )
            })?;
            let receiver = cryptobox::PublicKey::try_from(code.public_key()).map_err(|error| {
                Error::malformed(format!("invalid pairing public key: {error}"))
            })?;
            let sealed = cryptobox::CryptoBox::encrypt_sealed(
                user_key.private_key().as_bytes(),
                &receiver,
            )
            .map_err(|error| Error::malformed(format!("sealing the user key failed: {error}")))?;
            body.insert("userPrivateKey".to_owned(), json!(base64url(&sealed)));
        }

        if admin {
            let user_key = self.options.user_key().ok_or_else(|| Error::invalid_state(
                "Making a device an administrator's takes the user key, which this client does not have",
            ))?;
            let nonce = pending.nonce().ok_or_else(|| {
                Error::invalid_state("The Director did not say which nonce the device signed")
            })?;
            let mut message = pending.device_id().as_bytes().to_vec();
            message.extend_from_slice(nonce);
            let signature = user_key.private_key().sign(&message)?;
            body.insert("admin".to_owned(), json!(true));
            body.insert("userSig".to_owned(), json!(base64url(&signature)));
        }

        if let Some(passphrase) = passphrase {
            body.insert("passphrase".to_owned(), json!(passphrase));
        }
        self.execute(
            Method::PATCH,
            &device_registration_path(registration_id),
            Some(Value::Object(body)),
        )
        .await
    }

    async fn execute(&self, method: Method, path: &str, body: Option<Value>) -> Result<()> {
        let response = self.raw(method, path, body, None, true).await?;
        self.check_response(response).await?;
        Ok(())
    }

    async fn get_optional<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<Option<T>> {
        let response = self.raw(Method::GET, path, None, None, true).await?;
        if response.status() == StatusCode::NOT_FOUND || response.status() == StatusCode::NO_CONTENT
        {
            return Ok(None);
        }
        let response = self.check_response(response).await?;
        response
            .json::<T>()
            .await
            .map(Some)
            .map_err(|error| Error::malformed(error.to_string()))
    }

    async fn get_list<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<Vec<T>> {
        self.get_list_inner(path, true).await
    }

    async fn get_list_unauth<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<Vec<T>> {
        self.get_list_inner(path, false).await
    }

    async fn get_list_inner<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        authenticated: bool,
    ) -> Result<Vec<T>> {
        let response = self
            .raw(Method::GET, path, None, None, authenticated)
            .await?;
        let response = self.check_response(response).await?;
        response
            .json::<Vec<T>>()
            .await
            .map_err(|error| Error::malformed(error.to_string()))
    }

    async fn fetch_page<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        page: u64,
        page_size: u64,
    ) -> Result<PaginatedResult<T>> {
        let path = if page > 0 {
            format!("{path}?page={page}&pageSize={page_size}")
        } else {
            path.to_owned()
        };
        let response = self.raw(Method::GET, &path, None, None, true).await?;
        let response = self.check_response(response).await?;
        response
            .json::<PaginatedResult<T>>()
            .await
            .map_err(|error| Error::malformed(error.to_string()))
    }

    async fn fetch_avatar(&self, path: &str) -> Result<Option<Avatar>> {
        let response = self.raw(Method::GET, path, None, None, true).await?;
        if response.status() == StatusCode::NOT_FOUND || response.status() == StatusCode::NO_CONTENT
        {
            return Ok(None);
        }
        let response = self.check_response(response).await?;
        avatar_from_response(response).await.map(Some)
    }

    async fn refresh_avatar_inner(&self, path: &str, held: &Avatar) -> Result<AvatarRefresh> {
        if !held.has_validators() {
            return match self.fetch_avatar(path).await? {
                Some(avatar) => Ok(AvatarRefresh::changed(avatar)),
                None => Ok(AvatarRefresh::removed()),
            };
        }
        let mut headers = Vec::new();
        if let Some(e_tag) = held.e_tag() {
            headers.push(("If-None-Match".to_owned(), e_tag.to_owned()));
        }
        if let Some(last_modified) = held.last_modified() {
            headers.push(("If-Modified-Since".to_owned(), last_modified.to_owned()));
        }
        let response = self
            .raw_with_headers(Method::GET, path, None, None, true, &headers)
            .await?;
        match response.status() {
            StatusCode::NOT_MODIFIED => Ok(AvatarRefresh::unchanged(held.clone())),
            StatusCode::NOT_FOUND | StatusCode::NO_CONTENT => Ok(AvatarRefresh::removed()),
            _ => {
                let response = self.check_response(response).await?;
                Ok(AvatarRefresh::changed(
                    avatar_from_response(response).await?,
                ))
            }
        }
    }

    async fn auth_request(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<reqwest::Response> {
        self.check_open()?;
        let token = self.access_token().await?;
        let url = self
            .auth_base_url
            .join(path.trim_start_matches('/'))
            .map_err(|error| Error::network(error.to_string()))?;
        let mut request = self.client.request(method, url).bearer_auth(token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await?;
        if response.status() == StatusCode::UNAUTHORIZED {
            self.clear_token();
            let text = response.text().await.unwrap_or_default();
            return Err(Error::Unauthorized(parse_error_message(&text)));
        }
        self.check_response(response).await
    }

    fn url(&self, path: &str) -> Result<Url> {
        self.base_url
            .join(path.trim_start_matches('/'))
            .map_err(|e| Error::network(e.to_string()))
    }
}

fn api_base_url(director_url: &Url, prefix: &str) -> Url {
    let mut base_url = director_url.clone();
    let path = base_url.path().trim_end_matches('/');
    let path = if path.ends_with(prefix) {
        format!("{path}/")
    } else {
        format!("{path}/{prefix}/")
    };
    base_url.set_path(&path);
    base_url.set_query(None);
    base_url.set_fragment(None);
    base_url
}

fn avatar_content_type(content_type: &str) -> Result<&'static str> {
    match content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "image/png" => Ok("image/png"),
        "image/jpeg" | "image/jpg" => Ok("image/jpeg"),
        _ => Err(Error::InvalidRequest(
            "Unsupported avatar type (PNG or JPEG only)".to_owned(),
        )),
    }
}

fn avatar_content_type_of(file: &Path) -> Result<&'static str> {
    let name = file
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();

    if name.ends_with(".png") {
        Ok("image/png")
    } else if name.ends_with(".jpg") || name.ends_with(".jpeg") {
        Ok("image/jpeg")
    } else {
        Err(Error::InvalidRequest(format!(
            "Unsupported avatar file (.png, .jpg or .jpeg only): {}",
            file.display()
        )))
    }
}

fn device_registration_path(registration_id: &str) -> String {
    format!("devices/registrations/{registration_id}")
}

async fn avatar_from_response(response: reqwest::Response) -> Result<Avatar> {
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_owned();
    let e_tag = response
        .headers()
        .get(reqwest::header::ETAG)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let last_modified = response
        .headers()
        .get(reqwest::header::LAST_MODIFIED)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let data = response.bytes().await?.to_vec();
    Ok(Avatar::of(content_type, data, e_tag, last_modified))
}

async fn revision_from_response(response: reqwest::Response) -> Result<i64> {
    let text = response.text().await?;
    if text.trim().is_empty() {
        return Ok(-1);
    }
    let value: Value =
        serde_json::from_str(&text).map_err(|error| Error::malformed(error.to_string()))?;
    Ok(value
        .get("profileRevision")
        .and_then(Value::as_i64)
        .unwrap_or(-1))
}

fn parse_error_message(text: &str) -> String {
    let trimmed = text.trim();
    let Ok(value) = serde_json::from_str::<Value>(trimmed) else {
        return trimmed.to_owned();
    };

    if let Some(msg) = value.get("message").and_then(Value::as_str) {
        return msg.to_owned();
    }
    if let Some(err) = value.get("error").and_then(Value::as_str) {
        return err.to_owned();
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

struct Challenge {
    token: Vec<u8>,
    signature: Vec<u8>,
    nonce: [u8; 32],
    n: u32,
    k: u32,
    effort: u32,
}

impl Challenge {
    fn parse(body: Value) -> Result<Self> {
        use base64::Engine;

        let decode = |name: &str| {
            body.get(name)
                .and_then(Value::as_str)
                .ok_or_else(|| Error::malformed(format!("missing '{name}'")))
                .and_then(|value| {
                    let clean = value.trim_end_matches('=');
                    base64::engine::general_purpose::URL_SAFE_NO_PAD
                        .decode(clean)
                        .map_err(|error| Error::malformed(format!("invalid '{name}': {error}")))
                })
        };
        let nonce = decode("nonce")?;
        let nonce = nonce
            .try_into()
            .map_err(|_| Error::malformed("'nonce' must contain 32 bytes"))?;
        let unsigned = |name: &str| {
            body.get(name)
                .and_then(Value::as_u64)
                .and_then(|value| value.try_into().ok())
                .ok_or_else(|| Error::malformed(format!("invalid '{name}'")))
        };
        Ok(Self {
            token: decode("challenge")?,
            signature: decode("challengeSig")?,
            nonce,
            n: unsigned("n")?,
            k: unsigned("k")?,
            effort: unsigned("effort")?,
        })
    }
}

fn insert_optional_string(body: &mut Value, name: &str, value: Option<&str>) {
    if let Some(value) = value {
        body[name] = json!(value);
    }
}
