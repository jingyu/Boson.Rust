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
    path::{Path, PathBuf},
};

use boson_crypto::secret_stream::KEY_BYTES;

use crate::{Error, IonObject, IonStore, Result};

#[derive(Clone, Debug)]
pub enum PutContent {
    Bytes(Vec<u8>),
    File(PathBuf),
}

impl From<Vec<u8>> for PutContent {
    fn from(value: Vec<u8>) -> Self {
        Self::Bytes(value)
    }
}

impl From<&[u8]> for PutContent {
    fn from(value: &[u8]) -> Self {
        Self::Bytes(value.to_vec())
    }
}

impl From<PathBuf> for PutContent {
    fn from(value: PathBuf) -> Self {
        Self::File(value)
    }
}

impl From<&Path> for PutContent {
    fn from(value: &Path) -> Self {
        Self::File(value.to_path_buf())
    }
}

pub struct PutRequest<'a> {
    pub(crate) store: &'a IonStore,
    pub(crate) name: Option<String>,
    pub(crate) content_type: Option<String>,
    pub(crate) ttl: u64,
    pub(crate) metadata: HashMap<String, String>,
    pub(crate) encryption_key: Option<Vec<u8>>,
    pub(crate) content: Option<PutContent>,
    pub(crate) content_length: Option<u64>,
}

impl<'a> PutRequest<'a> {
    pub(crate) fn new(store: &'a IonStore) -> Self {
        Self {
            store,
            name: None,
            content_type: None,
            ttl: 0,
            metadata: HashMap::new(),
            encryption_key: None,
            content: None,
            content_length: None,
        }
    }

    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    pub fn content_type(mut self, content_type: impl Into<String>) -> Self {
        self.content_type = Some(content_type.into());
        self
    }

    pub fn ttl(mut self, ttl: u64) -> Self {
        self.ttl = ttl;
        self
    }

    pub fn content_length(mut self, content_length: u64) -> Self {
        self.content_length = Some(content_length);
        self
    }

    pub fn metadata(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.metadata.insert(key.into(), value.into());
        self
    }

    pub fn encrypt(mut self, key: impl AsRef<[u8]>) -> Result<Self> {
        let key = key.as_ref();
        if key.len() != KEY_BYTES {
            return Err(Error::invalid_input(format!(
                "Invalid encryptionKey: expected a {KEY_BYTES}-byte key, got {} bytes",
                key.len()
            )));
        }
        self.encryption_key = Some(key.to_vec());
        Ok(self)
    }

    pub fn content<C: Into<PutContent>>(mut self, content: C) -> Self {
        self.content = Some(content.into());
        self
    }

    pub async fn send(self) -> Result<IonObject> {
        self.store.put_request(self).await
    }
}
