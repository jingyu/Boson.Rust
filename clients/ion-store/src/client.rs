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
    collections::HashMap,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
    },
};

use reqwest::{
    header::{
        HeaderMap, HeaderName, HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_DISPOSITION,
        CONTENT_TYPE,
    },
    redirect::Policy,
    Client as HttpClient, Response, StatusCode,
};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use url::Url;

use boson_api::Id;
use boson_crypto::secret_stream;

use crate::{
    auth::TokenSource,
    errors::{Error, ErrorKind, IonStoreError, Result},
    ion_object::{
        encryption_descriptor, parse_encryption_descriptor,
        CHUNK_SIZE, CHUNK_SIZE_FOR_ENCRYPTION, HEADER_BYTES, ION_CONTENT_ID, ION_ENCRYPTED,
        ION_ENCRYPTION, ION_EXPIRE_AT, ION_TTL, ION_URI_SCHEME,
    },
    BytesIonObject, GetRequest, IonObject, Options, PaginatedResult, PutRequest,
};

const API_VERSION_PREFIX: &str = "/v1";

pub struct IonStore {
    client: HttpClient,
    service_url: Url,
    base_url: Url,
    service_peer_id: Id,
    user_id: Id,
    device_id: Id,
    tokens: TokenSource,
    closed: AtomicBool,
}

impl std::fmt::Debug for IonStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IonStore")
            .field("service_url", &self.service_url)
            .field("service_peer_id", &self.service_peer_id)
            .field("user_id", &self.user_id)
            .field("device_id", &self.device_id)
            .field("is_closed", &self.is_closed())
            .finish()
    }
}

impl IonStore {
    pub fn new(options: Options) -> Result<Self> {
        options.check_complete()?;
        let service_url = options.service_url().clone();
        let service_peer_id = *options.service_peer_id().unwrap();
        let user_id = *options.user_id().unwrap();
        let device_key = options.device_key().unwrap().clone();
        let device_id = Id::from(device_key.public_key());

        let mut base_url = service_url.clone();
        let path = base_url.path().trim_end_matches('/');
        base_url.set_path(&format!("{path}{API_VERSION_PREFIX}/"));
        base_url.set_query(None);
        base_url.set_fragment(None);

        let mut builder = reqwest::Client::builder().redirect(Policy::none());
        if service_url.scheme() == "https" {
            let tls = boson_http::tls::client_config(&service_peer_id)
                .map_err(|error| Error::network(format!("TLS setup failed: {error}")))?;
            builder = builder.tls_backend_preconfigured(tls);
        }
        let client = builder.build()?;

        Ok(Self {
            client,
            service_url,
            base_url,
            service_peer_id,
            user_id,
            device_id,
            tokens: TokenSource::new(device_key, user_id, service_peer_id),
            closed: AtomicBool::new(false),
        })
    }

    pub fn service_url(&self) -> &Url {
        &self.service_url
    }

    pub fn service_peer_id(&self) -> &Id {
        &self.service_peer_id
    }

    pub fn user_id(&self) -> &Id {
        &self.user_id
    }

    pub fn device_id(&self) -> &Id {
        &self.device_id
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }

    pub fn put(&self) -> PutRequest<'_> {
        PutRequest::new(self)
    }

    pub fn get(&self, id: &Id) -> GetRequest<'_> {
        GetRequest::new(self, None, *id)
    }

    pub fn get_from(&self, peer_id: &Id, id: &Id) -> GetRequest<'_> {
        GetRequest::new(self, Some(*peer_id), *id)
    }

    pub fn get_uri(&self, uri: &str) -> Result<GetRequest<'_>> {
        let rest = uri
            .strip_prefix("ions://")
            .ok_or_else(|| Error::invalid_input("Not an ions:// address"))?;
        if rest.contains('?') || rest.contains('#') {
            return Err(Error::invalid_input("Invalid Ion object URI"));
        }
        let (authority, path) = rest
            .split_once('/')
            .ok_or_else(|| Error::invalid_input("Invalid ions://<peerId>/<id> address"))?;
        if authority.is_empty() || path.is_empty() || path.contains('/') {
            return Err(Error::invalid_input("Invalid ions://<peerId>/<id> address"));
        }
        let peer = authority
            .parse::<Id>()
            .map_err(|error| Error::invalid_input(format!("Invalid peer id: {error}")))?;
        let id = path
            .parse::<Id>()
            .map_err(|error| Error::invalid_input(format!("Invalid object id: {error}")))?;
        if peer == self.service_peer_id {
            Ok(self.get(&id))
        } else {
            Ok(self.get_from(&peer, &id))
        }
    }

    pub async fn get_ion_object(&self, id: &Id) -> Result<Option<IonObject>> {
        self.check_open()?;
        let response = self
            .client
            .get(self.endpoint(&format!("objects/{id}"))?)
            .header(ACCEPT, "application/json")
            .send()
            .await?;
        match response.status() {
            StatusCode::OK => {
                let value: Value = response.json().await?;
                Ok(Some(IonObject::from_json(&value)?))
            }
            StatusCode::NOT_FOUND => Ok(None),
            _ => Err(response_error(response).await.into()),
        }
    }

    pub async fn exists(&self, id: &Id) -> Result<bool> {
        self.check_open()?;
        let response = self
            .client
            .head(self.endpoint(&format!("objects/{id}"))?)
            .send()
            .await?;
        match response.status() {
            StatusCode::OK => Ok(true),
            StatusCode::NOT_FOUND => Ok(false),
            _ => Err(response_error(response).await.into()),
        }
    }

    pub async fn list(&self, page: u64, page_size: u64) -> Result<PaginatedResult<IonObject>> {
        self.check_open()?;
        if page < 1 {
            return Err(Error::invalid_input("page must be >= 1"));
        }
        if page_size < 1 {
            return Err(Error::invalid_input("pageSize must be >= 1"));
        }
        let mut url = self.endpoint("objects")?;
        url.query_pairs_mut()
            .append_pair("page", &page.to_string())
            .append_pair("pageSize", &page_size.to_string());
        let response = self
            .send_authenticated(|token| {
                self.client
                    .get(url.clone())
                    .header(AUTHORIZATION, format!("Bearer {token}"))
            })
            .await?;
        if response.status() != StatusCode::OK {
            return Err(response_error(response).await.into());
        }
        let page_value: IonObjectPage = response.json().await?;
        Ok(PaginatedResult::new(
            page_value.page,
            page_value.page_size,
            page_value.total_items,
            page_value.items,
        ))
    }

    pub async fn delete(&self, id: &Id) -> Result<bool> {
        self.check_open()?;
        let url = self.endpoint(&format!("objects/{id}"))?;
        let response = self
            .send_authenticated(|token| {
                self.client
                    .delete(url.clone())
                    .header(AUTHORIZATION, format!("Bearer {token}"))
            })
            .await?;
        match response.status() {
            StatusCode::NO_CONTENT => Ok(true),
            StatusCode::NOT_FOUND => Ok(false),
            _ => Err(response_error(response).await.into()),
        }
    }

    pub(crate) async fn put_request(&self, mut request: PutRequest<'_>) -> Result<IonObject> {
        self.check_open()?;
        let content = request
            .content
            .take()
            .ok_or_else(|| Error::invalid_input("No content provided"))?;

        let (plain, inferred_name, inferred_type) = match content {
            crate::PutContent::Bytes(bytes) => (bytes, None, None),
            crate::PutContent::File(path) => {
                let name = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .map(str::to_owned);
                let content_type = file_content_type(&path).map(str::to_owned);
                let bytes = tokio::fs::read(&path).await.map_err(|error| {
                    IonStoreError::new(
                        ErrorKind::Io,
                        0,
                        -1,
                        format!("Cannot read file {}: {error}", path.display()),
                    )
                })?;
                (bytes, name, content_type)
            }
        };
        let name = request.name.take().or(inferred_name);
        let content_type = request
            .content_type
            .take()
            .or(inferred_type)
            .unwrap_or_else(|| "application/octet-stream".to_owned());

        let encrypted = request.encryption_key.is_some();
        let payload = if let Some(key) = request.encryption_key.as_deref() {
            encrypt_payload(&plain, key)?
        } else {
            plain
        };
        let digest: [u8; 32] = Sha256::digest(&payload).into();
        let expected_content_id = Id::from_bytes(digest);

        let mut headers = HeaderMap::new();
        insert_header(&mut headers, CONTENT_TYPE.as_str(), &content_type)?;
        if let Some(name) = name.as_deref() {
            insert_header(&mut headers, CONTENT_DISPOSITION.as_str(), &content_disposition(name))?;
        }
        if request.ttl > 0 {
            insert_header(&mut headers, ION_TTL, &request.ttl.to_string())?;
        }
        if encrypted {
            insert_header(&mut headers, ION_ENCRYPTED, "true")?;
            insert_header(
                &mut headers,
                ION_ENCRYPTION,
                &encryption_descriptor(CHUNK_SIZE),
            )?;
        }
        for (key, value) in &request.metadata {
            let key = if key.to_ascii_lowercase().starts_with("ion-") {
                key.clone()
            } else {
                format!("Ion-{key}")
            };
            if is_managed_on_put(&key) {
                continue;
            }
            insert_header(&mut headers, &key, value)?;
        }

        let url = self.endpoint("objects")?;
        let body = payload.clone();
        let response = self
            .send_authenticated(|token| {
                self.client
                    .post(url.clone())
                    .headers(headers.clone())
                    .header(AUTHORIZATION, format!("Bearer {token}"))
                    .body(body.clone())
            })
            .await?;
        if response.status() != StatusCode::CREATED {
            return Err(response_error(response).await.into());
        }
        let object: IonObject = response.json().await.map_err(|error| {
            IonStoreError::new(
                ErrorKind::Unknown,
                0,
                -1,
                format!("Malformed upload response: {error}"),
            )
        })?;
        if object.content_id() != &expected_content_id {
            return Err(IonStoreError::integrity(format!(
                "Upload integrity check failed: expected content id {}, server stored {}",
                expected_content_id,
                object.content_id()
            ))
            .into());
        }
        Ok(object)
    }

    pub(crate) async fn download(
        &self,
        peer_id: Option<Id>,
        id: &Id,
        decryption_key: Option<Vec<u8>>,
        raw: bool,
    ) -> Result<Option<BytesIonObject>> {
        self.check_open()?;
        let owner_peer_id = peer_id.unwrap_or(self.service_peer_id);
        let path = if peer_id.is_some() {
            format!("objects/{owner_peer_id}/{id}")
        } else {
            format!("objects/{id}")
        };
        let response = self
            .client
            .get(self.endpoint(&path)?)
            .send()
            .await?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if response.status() != StatusCode::OK {
            return Err(response_error(response).await.into());
        }
        let headers = response.headers().clone();
        let content_id_header = header_value(&headers, ION_CONTENT_ID).ok_or_else(|| {
            IonStoreError::integrity("Missing Ion-Content-Id header")
        })?;
        let expected_content_id = content_id_header.parse::<Id>().map_err(|error| {
            IonStoreError::integrity(format!("Malformed Ion-Content-Id header: {error}"))
        })?;
        let body = response.bytes().await?.to_vec();
        let digest: [u8; 32] = Sha256::digest(&body).into();
        let actual_content_id = Id::from_bytes(digest);
        if actual_content_id != expected_content_id {
            return Err(IonStoreError::integrity(format!(
                "Integrity check failed for object {id}: expected content id {}, computed {}",
                expected_content_id, actual_content_id
            ))
            .into());
        }

        let encrypted = header_value(&headers, ION_ENCRYPTED)
            .map(|value| value.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let content = if raw {
            body.clone()
        } else if encrypted {
            let key = decryption_key.as_deref().ok_or_else(|| {
                IonStoreError::decryption(format!(
                    "Object {id} is encrypted; supply its key with decrypt(), or ask for raw()"
                ))
            })?;
            let chunk_size = parse_encryption_descriptor(header_value(&headers, ION_ENCRYPTION))
                .map_err(|error| IonStoreError::decryption(error))?;
            decrypt_payload(&body, key, chunk_size)?
        } else if decryption_key.is_some() {
            return Err(IonStoreError::decryption(format!(
                "Object {id} is not encrypted, but a decryption key was supplied"
            ))
            .into());
        } else {
            body.clone()
        };

        let mut metadata = HashMap::new();
        for (name, value) in &headers {
            let name = name.as_str();
            if name.to_ascii_lowercase().starts_with("ion-") && !is_reserved(name) {
                if let Ok(value) = value.to_str() {
                    metadata.insert(ion_metadata_key(name), Value::String(value.to_owned()));
                }
            }
        }
        let expire_at = header_value(&headers, ION_EXPIRE_AT)
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0);
        let object = IonObject::new(
            *id,
            expected_content_id,
            header_value(&headers, CONTENT_DISPOSITION.as_str())
                .and_then(parse_content_disposition),
            body.len() as u64,
            header_value(&headers, CONTENT_TYPE.as_str()).map(str::to_owned),
            encrypted,
            expire_at,
            metadata,
            Some(format!("{ION_URI_SCHEME}://{owner_peer_id}/{id}")),
        );
        Ok(Some(BytesIonObject::new(object, content)))
    }

    fn endpoint(&self, path: &str) -> Result<Url> {
        self.base_url
            .join(path.trim_start_matches('/'))
            .map_err(|error| Error::network(error.to_string()))
    }

    fn check_open(&self) -> Result<()> {
        if self.is_closed() {
            Err(Error::invalid_state("Client is closed"))
        } else {
            Ok(())
        }
    }

    async fn send_authenticated<F>(&self, build: F) -> Result<Response>
    where
        F: Fn(&str) -> reqwest::RequestBuilder,
    {
        let token = self.tokens.token()?;
        let response = build(&token).send().await?;
        if response.status() == StatusCode::UNAUTHORIZED && self.tokens.rejected(&token) {
            let fresh = self.tokens.token()?;
            return Ok(build(&fresh).send().await?);
        }
        Ok(response)
    }
}

pub type Client = IonStore;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IonObjectPage {
    #[serde(default)]
    page: u64,
    #[serde(default)]
    page_size: u64,
    #[serde(default)]
    total_items: u64,
    #[serde(default)]
    items: Vec<IonObject>,
}

fn header_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

async fn response_error(response: Response) -> IonStoreError {
    let status = response.status().as_u16();
    let retry_after = response
        .headers()
        .get("retry-after")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    let body = response.text().await.unwrap_or_default();
    IonStoreError::from_response(status, &body, retry_after)
}

fn insert_header(headers: &mut HeaderMap, name: &str, value: &str) -> Result<()> {
    let name = HeaderName::from_bytes(name.as_bytes())
        .map_err(|error| Error::invalid_input(format!("Invalid header name '{name}': {error}")))?;
    let value = HeaderValue::from_str(value).map_err(|error| {
        Error::invalid_input(format!("Invalid header value for '{name}': {error}"))
    })?;
    headers.insert(name, value);
    Ok(())
}

fn is_reserved(name: &str) -> bool {
    name.eq_ignore_ascii_case(ION_TTL)
        || name.eq_ignore_ascii_case(ION_ENCRYPTED)
        || name.eq_ignore_ascii_case(ION_EXPIRE_AT)
        || name.eq_ignore_ascii_case(ION_CONTENT_ID)
}

fn is_managed_on_put(name: &str) -> bool {
    is_reserved(name) || name.eq_ignore_ascii_case(ION_ENCRYPTION)
}

fn ion_metadata_key(name: &str) -> String {
    name.split('-')
        .enumerate()
        .map(|(index, part)| {
            if index == 0 {
                part.to_string()
            } else {
                let mut chars = part.chars();
                match chars.next() {
                    Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
                    None => String::new(),
                }
            }
        })
        .collect::<Vec<_>>()
        .join("-")
}

fn file_content_type(path: &Path) -> Option<&'static str> {
    match path.extension().and_then(|extension| extension.to_str())?.to_ascii_lowercase().as_str() {
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "json" => Some("application/json"),
        "txt" => Some("text/plain"),
        "pdf" => Some("application/pdf"),
        "cbor" => Some("application/cbor"),
        _ => Some("application/octet-stream"),
    }
}

fn encrypt_payload(plain: &[u8], key: &[u8]) -> Result<Vec<u8>> {
    let mut encryption = secret_stream::encryption_stream(key)?;
    let mut output = encryption.header().to_vec();
    let mut offset = 0;
    while plain.len() - offset >= CHUNK_SIZE_FOR_ENCRYPTION {
        output.extend(encryption.push(&plain[offset..offset + CHUNK_SIZE_FOR_ENCRYPTION], None)?);
        offset += CHUNK_SIZE_FOR_ENCRYPTION;
    }
    output.extend(encryption.push_last(&plain[offset..], None)?);
    Ok(output)
}

fn decrypt_payload(cipher: &[u8], key: &[u8], encrypted_chunk_size: usize) -> Result<Vec<u8>> {
    if cipher.len() < HEADER_BYTES {
        return Err(IonStoreError::decryption("Encrypted stream is missing its header").into());
    }
    let mut decryption = secret_stream::decryption_stream(&cipher[..HEADER_BYTES], key)?;
    let body = &cipher[HEADER_BYTES..];
    let mut output = Vec::new();
    let mut offset = 0;
    while !decryption.is_complete() && body.len() - offset >= encrypted_chunk_size {
        output.extend(decryption.pull(&body[offset..offset + encrypted_chunk_size], None)?);
        offset += encrypted_chunk_size;
    }
    if !decryption.is_complete() && offset < body.len() {
        output.extend(decryption.pull(&body[offset..], None)?);
    }
    if !decryption.is_complete() {
        return Err(IonStoreError::decryption(
            "Encrypted stream is incomplete or truncated: final block marker not found",
        )
        .into());
    }
    Ok(output)
}

fn content_disposition(name: &str) -> String {
    let ascii: String = name
        .chars()
        .map(|character| {
            if character < '\u{20}' || character > '\u{7e}' || character == '"' || character == '\\' {
                '_'
            } else {
                character
            }
        })
        .collect();
    let encoded = rfc5987_encode(name);
    if encoded == ascii {
        format!("attachment; filename=\"{ascii}\"")
    } else {
        format!("attachment; filename=\"{ascii}\"; filename*=UTF-8''{encoded}")
    }
}

fn rfc5987_encode(value: &str) -> String {
    let mut output = String::new();
    for byte in value.as_bytes() {
        let byte = *byte;
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            output.push(byte as char);
        } else {
            output.push_str(&format!("%{byte:02X}"));
        }
    }
    output
}

fn parse_content_disposition(value: &str) -> Option<String> {
    let mut plain = None;
    let mut extended = None;
    for part in value.split(';').skip(1) {
        let Some((name, raw)) = part.trim().split_once('=') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let raw = raw.trim();
        let value = if raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2 {
            raw[1..raw.len() - 1].to_string()
        } else {
            raw.to_string()
        };
        if name == "filename" {
            plain = Some(value);
        } else if name == "filename*" {
            extended = Some(value);
        }
    }
    let mut value = extended
        .as_deref()
        .and_then(|value| value.split_once("''").map(|(_, value)| value))
        .map(percent_decode)
        .or(plain)?;
    value = value
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default()
        .to_string();
    if value.is_empty() {
        None
    } else {
        Some(value)
    }
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let Ok(byte) = u8::from_str_radix(&value[index + 1..index + 3], 16) {
                output.push(byte);
                index += 3;
                continue;
            }
        }
        output.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&output).into_owned()
}

#[cfg(test)]
#[path = "unitests/test_client.rs"]
mod test_client;
