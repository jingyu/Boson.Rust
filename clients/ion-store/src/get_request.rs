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

use std::path::Path;

use boson_api::Id;
use boson_crypto::secret_stream::KEY_BYTES;

use crate::{BytesIonObject, Error, IonObject, IonStore, Result};

pub struct GetRequest<'a> {
    pub(crate) store: &'a IonStore,
    pub(crate) peer_id: Option<Id>,
    pub(crate) id: Id,
    pub(crate) decryption_key: Option<Vec<u8>>,
    pub(crate) raw: bool,
}

impl<'a> GetRequest<'a> {
    pub(crate) fn new(store: &'a IonStore, peer_id: Option<Id>, id: Id) -> Self {
        Self {
            store,
            peer_id,
            id,
            decryption_key: None,
            raw: false,
        }
    }

    pub fn decrypt(mut self, key: impl AsRef<[u8]>) -> Result<Self> {
        if self.raw {
            return Err(Error::invalid_input("decrypt() and raw() are mutually exclusive"));
        }
        let key = key.as_ref();
        if key.len() != KEY_BYTES {
            return Err(Error::invalid_input(format!(
                "Invalid decryptionKey: expected a {KEY_BYTES}-byte key, got {} bytes",
                key.len()
            )));
        }
        self.decryption_key = Some(key.to_vec());
        Ok(self)
    }

    pub fn raw(mut self) -> Self {
        self.raw = true;
        self
    }

    pub fn id(&self) -> &Id {
        &self.id
    }

    pub fn peer_id(&self) -> Option<&Id> {
        self.peer_id.as_ref()
    }

    pub async fn to_bytes(self) -> Result<Option<BytesIonObject>> {
        self.store
            .download(self.peer_id, &self.id, self.decryption_key, self.raw)
            .await
    }

    pub async fn to_buffer(self, buffer: &mut Vec<u8>) -> Result<Option<IonObject>> {
        let Some(object) = self.to_bytes().await? else {
            return Ok(None);
        };
        let (metadata, content) = object.into_parts();
        buffer.extend_from_slice(&content);
        Ok(Some(metadata))
    }

    pub async fn to_file(self, path: impl AsRef<Path>) -> Result<Option<IonObject>> {
        let path = path.as_ref().to_path_buf();
        let Some(object) = self.to_bytes().await? else {
            let _ = tokio::fs::remove_file(&path).await;
            return Ok(None);
        };
        let (metadata, content) = object.into_parts();
        tokio::fs::write(&path, content).await?;
        Ok(Some(metadata))
    }
}
