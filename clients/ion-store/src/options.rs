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

use std::fmt;

use url::Url;

use boson_api::{
    signature::{KeyPair, PrivateKey},
    Id,
};

use crate::{Error, Result};

#[derive(Clone)]
pub struct Options {
    service_url: Url,
    service_peer_id: Option<Id>,
    user_id: Option<Id>,
    device_key: Option<KeyPair>,
}

impl fmt::Debug for Options {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Options")
            .field("service_url", &self.service_url)
            .field("service_peer_id", &self.service_peer_id)
            .field("user_id", &self.user_id)
            .field("has_device_key", &self.device_key.is_some())
            .finish()
    }
}

impl Options {
    pub fn new(service_url: impl AsRef<str>) -> Result<Self> {
        let url = Url::parse(service_url.as_ref())
            .map_err(|error| Error::invalid_input(format!("Invalid Ion Store URL: {error}")))?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(Error::invalid_input(
                "Ion Store URL must use http or https",
            ));
        }
        Ok(Self {
            service_url: url,
            service_peer_id: None,
            user_id: None,
            device_key: None,
        })
    }

    pub fn with_service_peer_id(mut self, peer_id: Id) -> Self {
        self.service_peer_id = Some(peer_id);
        self
    }

    pub fn with_user_id(mut self, user_id: Id) -> Self {
        self.user_id = Some(user_id);
        self
    }

    pub fn with_user_keypair(self, key: KeyPair) -> Self {
        self.with_user_id(Id::from(key.public_key()))
    }

    pub fn with_user_private_key(self, key: PrivateKey) -> Self {
        self.with_user_keypair(KeyPair::from(key))
    }

    pub fn with_user_private_key_str(self, private_key: &str) -> Result<Self> {
        let key = PrivateKey::try_from(private_key)?;
        Ok(self.with_user_private_key(key))
    }

    pub fn with_user_private_key_bytes(self, private_key: &[u8]) -> Result<Self> {
        let key = PrivateKey::try_from(private_key)?;
        Ok(self.with_user_private_key(key))
    }

    pub fn with_device_keypair(mut self, key: KeyPair) -> Self {
        self.device_key = Some(key);
        self
    }

    pub fn with_device_private_key(self, key: PrivateKey) -> Self {
        self.with_device_keypair(KeyPair::from(key))
    }

    pub fn with_device_private_key_str(self, private_key: &str) -> Result<Self> {
        let key = PrivateKey::try_from(private_key)?;
        Ok(self.with_device_private_key(key))
    }

    pub fn with_device_private_key_bytes(self, private_key: &[u8]) -> Result<Self> {
        let key = PrivateKey::try_from(private_key)?;
        Ok(self.with_device_private_key(key))
    }

    pub fn service_url(&self) -> &Url {
        &self.service_url
    }

    pub fn service_peer_id(&self) -> Option<&Id> {
        self.service_peer_id.as_ref()
    }

    pub fn user_id(&self) -> Option<&Id> {
        self.user_id.as_ref()
    }

    pub fn device_id(&self) -> Option<Id> {
        self.device_key.as_ref().map(|key| Id::from(key.public_key()))
    }

    pub fn device_key(&self) -> Option<&KeyPair> {
        self.device_key.as_ref()
    }

    pub(crate) fn check_complete(&self) -> Result<()> {
        if self.service_peer_id.is_none() {
            return Err(Error::invalid_input("servicePeerId must be set"));
        }
        if self.user_id.is_none() {
            return Err(Error::invalid_input("user identity must be set"));
        }
        if self.device_key.is_none() {
            return Err(Error::invalid_input("deviceKey must be set"));
        }
        Ok(())
    }
}
