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
    sync::atomic::{AtomicBool, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use base64::Engine as _;
use reqwest::StatusCode;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use url::Url;

use boson_api::{
    cryptobox, random_array,
    signature::{KeyPair as SignKeyPair, PrivateKey as SignPrivateKey},
    Id,
};

use crate::{
    base64url, AuthProvider, Client, DeviceApproval, DeviceRegistration, EnrollmentCode, Error,
    GuestOptions, NodeStatus, PairingCode, PendingEnrollment, PendingSignIn, Plan,
    RegistrationOptions, Result,
};

const API_PREFIX: &str = "api/v1";
const NONCE_SIZE: usize = 32;
const REGISTRATION_WAIT: u64 = 50;
const MAX_ENROLLMENT_WAIT_LOOPS: usize = 10;

/// Unauthenticated Director client used during bootstrap and recovery.
pub struct GuestClient {
    client: reqwest::Client,
    base_url: Url,
    options: GuestOptions,
    closed: AtomicBool,
}

impl fmt::Debug for GuestClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuestClient")
            .field("director_url", self.options.director_url())
            .field("node_id", &self.options.node_id())
            .field("is_closed", &self.is_closed())
            .finish()
    }
}

impl GuestClient {
    pub fn new(options: GuestOptions) -> Result<Self> {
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
            options,
            closed: AtomicBool::new(false),
        })
    }

    pub fn options(&self) -> &GuestOptions {
        &self.options
    }

    pub fn director_url(&self) -> &Url {
        self.options.director_url()
    }

    pub fn get_director_url(&self) -> &Url {
        self.director_url()
    }

    pub fn node_id(&self) -> Option<&Id> {
        self.options.node_id()
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }

    /// Derives the authenticated client with the same Director URL, node pin and transport mode.
    pub fn into_client(self, user_id: Id, device_key: SignKeyPair) -> Result<Client> {
        self.check_open()?;
        let options = self.options.authenticated_options(user_id, device_key)?;
        Client::new(options)
    }

    /// Java-compatible alias for deriving an authenticated client without consuming the guest.
    pub fn client(&self, user_id: Id, device_key: SignKeyPair) -> Result<Client> {
        self.check_open()?;
        let options = self.options.authenticated_options(user_id, device_key)?;
        Client::new(options)
    }

    pub async fn get_node_id(&self) -> Result<Id> {
        self.check_open()?;
        let body: Value = self.get_json("client", &["id"], &[]).await?;
        let id = body
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::malformed("missing 'id'"))?;
        id.parse::<Id>()
            .map_err(|error| Error::malformed(format!("error parsing node id {error}")))
    }

    pub async fn get_node_status(&self) -> Result<NodeStatus> {
        self.check_open()?;
        self.get_json("client", &["node"], &[]).await
    }

    pub async fn get_plans(&self) -> Result<Vec<Plan>> {
        self.check_open()?;
        self.get_json("client", &["plans"], &[]).await
    }

    pub async fn get_registration_options(&self) -> Result<RegistrationOptions> {
        self.check_open()?;
        self.get_json("client", &["registration"], &[]).await
    }

    pub async fn get_providers(&self) -> Result<Vec<AuthProvider>> {
        self.check_open()?;
        self.get_json("auth", &["providers"], &[]).await
    }

    pub fn authorize_url(&self, provider_id: &str, redirect_uri: &str) -> Result<String> {
        self.authorization_url(provider_id, redirect_uri, false)
    }

    pub fn passphrase_reset_url(&self, provider_id: &str, redirect_uri: &str) -> Result<String> {
        self.authorization_url(provider_id, redirect_uri, true)
    }

    fn authorization_url(
        &self,
        provider_id: &str,
        redirect_uri: &str,
        reset: bool,
    ) -> Result<String> {
        let provider_id = provider_id.trim();
        if provider_id.is_empty() {
            return Err(Error::invalid_input("providerId cannot be empty"));
        }
        let mut url = self
            .base_url
            .join(&format!(
                "auth/oauth/{}/authorize",
                percent_encode_path(provider_id)
            ))
            .map_err(|error| Error::network(error.to_string()))?;
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("redirect_uri", redirect_uri);
            if reset {
                query.append_pair("purpose", "passphrase-reset");
            }
        }
        Ok(url.to_string())
    }

    pub async fn redeem_recovery_code(&self, user_id: &Id, code: &str) -> Result<String> {
        self.check_open()?;
        let value: Value = self
            .post_json(
                "client",
                &["passphrase", "reset", "code"],
                json!({ "userId": user_id.to_base58(), "code": code }),
            )
            .await?;
        value
            .get("grant")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| Error::malformed("recovery response is missing 'grant'"))
    }

    pub async fn reset_passphrase(&self, grant: &str, new_passphrase: &str) -> Result<()> {
        self.check_open()?;
        let _: Value = self
            .post_json(
                "client",
                &["passphrase", "reset"],
                json!({ "grant": grant, "passphrase": new_passphrase }),
            )
            .await?;
        Ok(())
    }

    pub async fn request_device_registration(
        &self,
        device_key: SignKeyPair,
        device_name: &str,
        app: &str,
    ) -> Result<DeviceRegistration> {
        self.request_device_registration_with_user_key(device_key, device_name, app, false)
            .await
    }

    pub async fn request_device_registration_with_user_key(
        &self,
        device_key: SignKeyPair,
        device_name: &str,
        app: &str,
        wants_user_key: bool,
    ) -> Result<DeviceRegistration> {
        self.check_open()?;
        if device_name.trim().is_empty() || app.trim().is_empty() {
            return Err(Error::invalid_input(
                "Device name and app name cannot be empty",
            ));
        }
        let device_id = Id::from(device_key.public_key());
        let nonce = random_array::<NONCE_SIZE>();
        let signature = device_key.private_key().sign(&nonce)?;
        let value: Value = self
            .post_json(
                "client",
                &["devices", "registrations"],
                json!({
                    "deviceId": device_id.to_base58(),
                    "deviceName": device_name,
                    "appName": app,
                    "nonce": base64url(&nonce),
                    "sig": base64url(&signature),
                    "wantsUserKey": wants_user_key,
                }),
            )
            .await?;
        let registration_id = value
            .get("registrationId")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::malformed("registration response is missing 'registrationId'"))?
            .to_owned();
        let sealing_key = cryptobox::KeyPair::random();
        let pairing_code = PairingCode::new(
            registration_id.clone(),
            sealing_key.public_key().as_bytes().to_vec(),
        );
        Ok(DeviceRegistration::new(
            registration_id,
            device_id,
            device_key,
            sealing_key,
            pairing_code,
            wants_user_key,
        ))
    }

    pub async fn finish_device_registration(
        &self,
        registration: &DeviceRegistration,
    ) -> Result<DeviceApproval> {
        self.check_open()?;
        let nonce = random_array::<NONCE_SIZE>();
        let signature = registration.device_key().private_key().sign(&nonce)?;
        let response = self
            .client
            .post(self.url_path(
                "client",
                &["devices", "registrations", registration.registration_id()],
            )?)
            .json(&json!({
                "deviceId": registration.device_id().to_base58(),
                "nonce": base64url(&nonce),
                "sig": base64url(&signature),
            }))
            .send()
            .await?;
        let value: Value = self.response_json(response).await?;
        let user_id = value
            .get("userId")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::malformed("registration response is missing 'userId'"))?
            .parse::<Id>()
            .map_err(|error| Error::malformed(format!("invalid userId: {error}")))?;

        let user_key = match value.get("userPrivateKey").and_then(Value::as_str) {
            Some(sealed_text) => {
                let sealed = decode_b64_any(sealed_text).map_err(|error| {
                    Error::malformed(format!("invalid sealed user key: {error}"))
                })?;
                let plain = cryptobox::CryptoBox::decrypt_sealed(
                    &sealed,
                    registration.sealing_key().public_key(),
                    registration.sealing_key().private_key(),
                )
                .map_err(|error| {
                    Error::malformed(format!("could not open the sealed user key: {error}"))
                })?;
                let private = SignPrivateKey::try_from(plain.as_slice()).map_err(|error| {
                    Error::malformed(format!("the approved user key is invalid: {error}"))
                })?;
                let approved = SignKeyPair::from(private);
                if Id::from(approved.public_key()) != user_id {
                    return Err(Error::malformed(
                        "The approved user key does not match the user id",
                    ));
                }
                Some(approved)
            }
            None => None,
        };
        Ok(DeviceApproval::new(user_id, user_key))
    }

    pub async fn request_sign_in(&self, app: &str) -> Result<PendingSignIn> {
        self.check_open()?;
        if app.trim().is_empty() {
            return Err(Error::invalid_input("app cannot be empty"));
        }
        let secret = random_array::<NONCE_SIZE>();
        let secret_hash = Sha256::digest(secret);
        let value: Value = self
            .post_json(
                "client",
                &["auth", "requests"],
                json!({
                    "app": app,
                    "secretHash": base64_standard(&secret_hash),
                }),
            )
            .await?;
        let request_id = value
            .get("requestId")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::malformed("sign-in response is missing 'requestId'"))?
            .to_owned();
        let number = value
            .get("number")
            .and_then(Value::as_u64)
            .and_then(|number| number.try_into().ok())
            .ok_or_else(|| Error::malformed("sign-in response is missing 'number'"))?;
        Ok(PendingSignIn::new(request_id, number, secret.to_vec()))
    }

    pub async fn finish_sign_in(&self, pending: &PendingSignIn) -> Result<String> {
        self.check_open()?;
        let value: Value = self
            .post_json(
                "client",
                &["auth", "requests", pending.request_id()],
                json!({ "secret": base64_standard(pending.secret()) }),
            )
            .await?;
        value
            .get("token")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| Error::malformed("sign-in response is missing 'token'"))
    }

    pub async fn claim_enrollment(
        &self,
        code: &EnrollmentCode,
        user_key: &SignKeyPair,
        device_key: &SignKeyPair,
        device_name: &str,
        app: &str,
    ) -> Result<PendingEnrollment> {
        self.check_open()?;
        let user_id = Id::from(user_key.public_key());
        let device_id = Id::from(device_key.public_key());
        if user_key.public_key().as_bytes() == device_key.public_key().as_bytes() {
            return Err(Error::invalid_input(
                "The device key must not be the user key",
            ));
        }
        let nonce = random_array::<NONCE_SIZE>();
        let user_signature = user_key
            .private_key()
            .sign(&code.claim_message(&user_id, &nonce))?;
        let device_signature = device_key
            .private_key()
            .sign(&code.claim_message(&device_id, &nonce))?;
        let value: Value = self
            .post_json(
                "client",
                &["enrollments", code.request_id().to_base58().as_str()],
                json!({
                    "userId": user_id.to_base58(),
                    "deviceId": device_id.to_base58(),
                    "deviceName": device_name,
                    "app": app,
                    "nonce": base64url(&nonce),
                    "userSig": base64url(&user_signature),
                    "deviceSig": base64url(&device_signature),
                }),
            )
            .await?;
        let number = value
            .get("number")
            .and_then(Value::as_u64)
            .and_then(|number| number.try_into().ok())
            .ok_or_else(|| Error::malformed("enrollment response is missing 'number'"))?;
        let expires_in = value
            .get("expiresIn")
            .and_then(Value::as_i64)
            .unwrap_or(300);
        Ok(PendingEnrollment::new(
            code.clone(),
            device_id,
            number,
            now_millis() + expires_in * 1000,
        ))
    }

    pub async fn finish_enrollment(&self, pending: &PendingEnrollment) -> Result<()> {
        self.check_open()?;
        for _ in 0..MAX_ENROLLMENT_WAIT_LOOPS {
            let value: EnrollmentStatus = self
                .get_json_with_query(
                    "client",
                    &[
                        "enrollments",
                        pending.code().request_id().to_base58().as_str(),
                    ],
                    &[
                        ("deviceId".to_owned(), pending.device_id().to_base58()),
                        ("wait".to_owned(), REGISTRATION_WAIT.to_string()),
                    ],
                )
                .await?;
            match value.state.as_str() {
                "approved" => return Ok(()),
                "denied" => {
                    return Err(Error::RegistrationDenied(
                        "The enrollment request was denied".to_owned(),
                    ))
                }
                "expired" => {
                    return Err(Error::RegistrationExpired(
                        "The enrollment request expired".to_owned(),
                    ))
                }
                "claimed" => continue,
                other => {
                    return Err(Error::malformed(format!(
                        "unknown enrollment state '{other}'"
                    )));
                }
            }
        }
        Err(Error::invalid_state("The enrollment request is still waiting"))
    }

    async fn get_json<T: serde::de::DeserializeOwned>(
        &self,
        scope: &str,
        segments: &[&str],
        query: &[(String, String)],
    ) -> Result<T> {
        self.get_json_with_query(scope, segments, query).await
    }

    async fn get_json_with_query<T: serde::de::DeserializeOwned>(
        &self,
        scope: &str,
        segments: &[&str],
        query: &[(String, String)],
    ) -> Result<T> {
        let mut url = self.url_path(scope, segments)?;
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (key, value) in query {
                pairs.append_pair(key, value);
            }
        }
        let response = self.client.get(url).send().await?;
        self.response_json(response).await
    }

    async fn post_json<T: serde::de::DeserializeOwned>(
        &self,
        scope: &str,
        segments: &[&str],
        body: Value,
    ) -> Result<T> {
        let url = self.url_path(scope, segments)?;
        let response = self.client.post(url).json(&body).send().await?;
        self.response_json(response).await
    }

    async fn response_json<T: serde::de::DeserializeOwned>(
        &self,
        response: reqwest::Response,
    ) -> Result<T> {
        let status = response.status();
        if !status.is_success() {
            let text = response.text().await.unwrap_or_default();
            return Err(guest_response_error(status, &text));
        }
        if status == StatusCode::NO_CONTENT {
            return serde_json::from_value(Value::Null)
                .map_err(|error| Error::malformed(error.to_string()));
        }
        response
            .json::<T>()
            .await
            .map_err(|error| Error::malformed(error.to_string()))
    }

    fn url_path(&self, scope: &str, segments: &[&str]) -> Result<Url> {
        let mut path = format!("{scope}");
        for segment in segments {
            path.push('/');
            path.push_str(&percent_encode_path(segment));
        }
        self.base_url
            .join(&path)
            .map_err(|error| Error::network(error.to_string()))
    }

    fn check_open(&self) -> Result<()> {
        if self.is_closed() {
            Err(Error::invalid_state("Guest client is closed"))
        } else {
            Ok(())
        }
    }
}

/// Java-compatible name for [`GuestClient`].
pub type DirectorGuest = GuestClient;

#[derive(Deserialize)]
struct EnrollmentStatus {
    state: String,
}

fn guest_response_error(status: StatusCode, text: &str) -> Error {
    let message = parse_error_message(text);
    match status.as_u16() {
        400 => Error::InvalidRequest(message),
        401 => Error::Unauthorized(message),
        403 => Error::Forbidden(message),
        404 => Error::NotFound(message),
        406 | 501 => Error::NotEnabled {
            status: status.as_u16(),
            message,
        },
        408 => Error::RegistrationExpired(message),
        409 | 410 => Error::Conflict(message),
        412 => Error::RegistrationDenied(message),
        428 => Error::PassphraseRequired(message),
        429 => Error::RateLimited(message),
        503 => Error::ServiceBusy(message),
        _ => Error::Server {
            status: status.as_u16(),
            message,
        },
    }
}

fn parse_error_message(text: &str) -> String {
    let trimmed = text.trim();
    let Ok(value) = serde_json::from_str::<Value>(trimmed) else {
        return if trimmed.is_empty() {
            "Director request failed".to_owned()
        } else {
            trimmed.to_owned()
        };
    };
    if let Some(message) = value.get("message").and_then(Value::as_str) {
        return message.to_owned();
    }
    if let Some(message) = value.get("error").and_then(Value::as_str) {
        return message.to_owned();
    }
    trimmed.to_owned()
}

fn base64_standard(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn decode_b64_any(value: &str) -> Result<Vec<u8>> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};

    let value = value.trim();
    if let Ok(bytes) = STANDARD.decode(value) {
        return Ok(bytes);
    }
    if let Ok(bytes) = STANDARD_NO_PAD.decode(value) {
        return Ok(bytes);
    }
    if let Ok(bytes) = URL_SAFE.decode(value) {
        return Ok(bytes);
    }
    if let Ok(bytes) = URL_SAFE_NO_PAD.decode(value) {
        return Ok(bytes);
    }
    Err(Error::invalid_input("Invalid base64 data"))
}

fn percent_encode_path(value: &str) -> String {
    let mut output = String::new();
    for byte in value.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            output.push(*byte as char);
        } else {
            output.push_str(&format!("%{byte:02X}"));
        }
    }
    output
}

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or_default()
}

#[cfg(test)]
#[path = "unitests/test_guest.rs"]
mod test_guest;
