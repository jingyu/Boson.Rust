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
    fmt,
    ops::Deref,
};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use boson_api::Id;

use crate::{Error, Result};


pub(crate) const ION_TTL: &str = "Ion-TTL";
pub(crate) const ION_ENCRYPTED: &str = "Ion-Encrypted";
pub(crate) const ION_EXPIRE_AT: &str = "Ion-Expire-At";
pub(crate) const ION_CONTENT_ID: &str = "Ion-Content-Id";
pub(crate) const ION_ENCRYPTION: &str = "Ion-Encryption";
pub(crate) const ION_URI_SCHEME: &str = "ions";
pub(crate) const ION_ENCRYPTION_SECRETSTREAM: &str = "secretstream/xchacha20poly1305";
pub(crate) const CHUNK_SIZE: usize = 32 * 1024;
pub(crate) const CHUNK_SIZE_FOR_ENCRYPTION: usize = CHUNK_SIZE - 17;
pub(crate) const HEADER_BYTES: usize = 24;
pub(crate) const ABYTES: usize = 17;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IonObject {
    id: Id,
    content_id: Id,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    content_type: Option<String>,
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    expire_at: u64,
    #[serde(default)]
    metadata: HashMap<String, Value>,
    #[serde(default)]
    uri: Option<String>,
}

impl IonObject {
    pub fn new(
        id: Id,
        content_id: Id,
        name: Option<String>,
        size: u64,
        content_type: Option<String>,
        encrypted: bool,
        expire_at: u64,
        metadata: HashMap<String, Value>,
        uri: Option<String>,
    ) -> Self {
        Self {
            id,
            content_id,
            name,
            size,
            content_type,
            encrypted,
            expire_at,
            metadata,
            uri,
        }
    }

    pub fn id(&self) -> &Id {
        &self.id
    }

    pub fn content_id(&self) -> &Id {
        &self.content_id
    }

    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn content_type(&self) -> Option<&str> {
        self.content_type.as_deref()
    }

    pub fn is_encrypted(&self) -> bool {
        self.encrypted
    }

    pub fn expire_at(&self) -> u64 {
        self.expire_at
    }

    pub fn metadata(&self) -> &HashMap<String, Value> {
        &self.metadata
    }

    pub fn uri(&self) -> Option<&str> {
        self.uri.as_deref()
    }

    pub fn plain_text_size(&self) -> Result<u64> {
        if !self.encrypted {
            return Ok(self.size);
        }
        let descriptor = self
            .metadata
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(ION_ENCRYPTION))
            .and_then(|(_, value)| value.as_str());
        let chunk_size = parse_encryption_descriptor(descriptor).map_err(|error| {
            Error::invalid_input(format!(
                "Cannot determine the plaintext size of object {}: {error}",
                self.id
            ))
        })?;
        plain_text_size(self.size, chunk_size).map_err(|error| {
            Error::invalid_input(format!(
                "Cannot determine the plaintext size of object {}: {error}",
                self.id
            ))
        })
    }

    pub fn from_json(value: &Value) -> Result<Self> {
        Ok(serde_json::from_value(value.clone())?)
    }

    pub fn parse(json: &str) -> Result<Self> {
        Ok(serde_json::from_str(json)?)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BytesIonObject {
    object: IonObject,
    content: Vec<u8>,
}

impl BytesIonObject {
    pub(crate) fn new(object: IonObject, content: Vec<u8>) -> Self {
        Self { object, content }
    }

    pub fn object(&self) -> &IonObject {
        &self.object
    }

    pub fn into_object(self) -> IonObject {
        self.object
    }

    pub fn content(&self) -> &[u8] {
        &self.content
    }

    pub fn bytes(&self) -> &[u8] {
        &self.content
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.content
    }

    pub fn into_parts(self) -> (IonObject, Vec<u8>) {
        (self.object, self.content)
    }
}

impl Deref for BytesIonObject {
    type Target = IonObject;

    fn deref(&self) -> &Self::Target {
        &self.object
    }
}

impl fmt::Display for IonObject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "IonObject {{ id: {}, content_id: {}, size: {}, encrypted: {} }}",
            self.id, self.content_id, self.size, self.encrypted
        )
    }
}

pub(crate) fn parse_encryption_descriptor(descriptor: Option<&str>) -> std::result::Result<usize, String> {
    let Some(descriptor) = descriptor else {
        return Ok(CHUNK_SIZE);
    };

    let mut parts = descriptor.split(';');
    let scheme = parts.next().unwrap_or_default().trim();
    if !scheme.eq_ignore_ascii_case(ION_ENCRYPTION_SECRETSTREAM) {
        return Err(format!("Unsupported encryption scheme: {descriptor}"));
    }

    for part in parts {
        let part = part.trim();
        if !part.to_ascii_lowercase().starts_with("chunk=") {
            continue;
        }
        let value = part[6..].trim();
        let chunk_size = value
            .parse::<usize>()
            .map_err(|_| format!("Malformed encryption chunk size: {part}"))?;
        if chunk_size <= ABYTES {
            return Err(format!("Invalid encryption chunk size: {chunk_size}"));
        }
        return Ok(chunk_size);
    }

    Err(format!("Encryption descriptor carries no chunk size: {descriptor}"))
}

pub(crate) fn encryption_descriptor(encrypted_chunk_size: usize) -> String {
    format!("{ION_ENCRYPTION_SECRETSTREAM}; chunk={encrypted_chunk_size}")
}

pub(crate) fn plain_text_size(cipher_text_size: u64, encrypted_chunk_size: usize) -> std::result::Result<u64, String> {
    let cipher_text_size = cipher_text_size as usize;
    if cipher_text_size < HEADER_BYTES + ABYTES {
        return Err(format!(
            "cipherTextSize must be >= {}",
            HEADER_BYTES + ABYTES
        ));
    }
    let body = cipher_text_size - HEADER_BYTES;
    let full_blocks = body / encrypted_chunk_size;
    if body % encrypted_chunk_size < ABYTES {
        return Err(format!(
            "Invalid cipherTextSize: {cipher_text_size} is not a ciphertext length for an encrypted chunk size of {encrypted_chunk_size}"
        ));
    }
    Ok((body - (full_blocks + 1) * ABYTES) as u64)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaginatedResult<T> {
    page: u64,
    page_size: u64,
    total_items: u64,
    items: Vec<T>,
}

impl<T> PaginatedResult<T> {
    pub fn new(page: u64, page_size: u64, total_items: u64, items: Vec<T>) -> Self {
        Self {
            page,
            page_size,
            total_items,
            items,
        }
    }

    pub fn page(&self) -> u64 {
        self.page
    }

    pub fn page_size(&self) -> u64 {
        self.page_size
    }

    pub fn total_items(&self) -> u64 {
        self.total_items
    }

    pub fn items(&self) -> &[T] {
        &self.items
    }

    pub fn into_items(self) -> Vec<T> {
        self.items
    }
}
