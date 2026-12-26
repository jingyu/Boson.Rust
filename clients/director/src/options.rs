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
pub struct DirectorOptions {
    director_url: Url,
    insecure: bool,

    node_id: Option<Id>,
    user_id: Option<Id>,
    user_key: Option<KeyPair>,
    device_id: Option<Id>,
    device_key: Option<KeyPair>,
}

impl DirectorOptions {
    pub fn new(url: impl AsRef<str>) -> Result<Self> {
        Ok(Self {
            director_url: parse_director_url(url.as_ref())?,
            node_id: None,
            user_key: None,
            user_id: None,
            device_id: None,
            device_key: None,
            insecure: false,
        })
    }

    /// Replaces the Director URL.
    pub fn with_director_url(mut self, url: impl std::fmt::Display) -> Result<Self> {
        self.director_url = parse_director_url(&url.to_string())?;
        Ok(self)
    }

    pub fn with_node_id(mut self, node_id: Id) -> Self {
        self.node_id = Some(node_id);
        self
    }

    /// Sets the user key pair from an encoded private key.
    pub fn with_user_private_key_str(self, private_key: &str) -> Result<Self> {
        let private_key = PrivateKey::try_from(private_key)?;
        Ok(self.with_user_private_key(private_key))
    }

    /// Sets the user key pair from raw private-key bytes.
    pub fn with_user_private_key_bytes(self, private_key: &[u8]) -> Result<Self> {
        let private_key = PrivateKey::try_from(private_key)?;
        Ok(self.with_user_private_key(private_key))
    }

    pub fn with_user_id(mut self, user_id: Id) -> Self {
        self.user_id = Some(user_id);
        self.user_key = None;
        self
    }

    pub fn with_user_private_key(self, sk: PrivateKey) -> Self {
        self.with_user_keypair(KeyPair::from(sk))
    }

    pub fn with_user_keypair(mut self, key: KeyPair) -> Self {
        self.user_id = Some(Id::from(key.public_key()));
        self.user_key = Some(key);
        self
    }

    /// Sets the device key pair from an encoded private key.
    pub fn with_device_private_key_str(self, private_key: &str) -> Result<Self> {
        let private_key = PrivateKey::try_from(private_key)?;
        Ok(self.with_device_private_key(private_key))
    }

    /// Sets the device key pair from raw private-key bytes.
    pub fn with_device_private_key_bytes(self, private_key: &[u8]) -> Result<Self> {
        let private_key = PrivateKey::try_from(private_key)?;
        Ok(self.with_device_private_key(private_key))
    }

    pub fn with_device_private_key(self, sk: PrivateKey) -> Self {
        self.with_device_keypair(KeyPair::from(sk))
    }

    pub fn with_device_keypair(mut self, key: KeyPair) -> Self {
        self.device_id = Some(Id::from(key.public_key()));
        self.device_key = Some(key);
        self
    }

    pub fn with_insecure(mut self, insecure: bool) -> Self {
        self.insecure = insecure;
        self
    }

    pub fn director_url(&self) -> &Url {
        &self.director_url
    }

    pub fn node_id(&self) -> Option<&Id> {
        self.node_id.as_ref()
    }

    pub fn user_id(&self) -> Option<&Id> {
        self.user_id.as_ref()
    }

    pub fn user_private_key(&self) -> Option<&PrivateKey> {
        self.user_key.as_ref().map(|kp| kp.private_key())
    }

    pub fn user_key(&self) -> Option<&KeyPair> {
        self.user_key.as_ref()
    }

    pub fn has_user_private_key(&self) -> bool {
        self.user_key.is_some()
    }

    pub fn device_id(&self) -> Option<&Id> {
        self.device_id.as_ref()
    }

    pub fn device_private_key(&self) -> Option<&PrivateKey> {
        self.device_key.as_ref().map(|kp| kp.private_key())
    }

    pub fn device_key(&self) -> Option<&KeyPair> {
        self.device_key.as_ref()
    }

    pub fn has_device_private_key(&self) -> bool {
        self.device_key.is_some()
    }

    pub fn is_insecure(&self) -> bool {
        self.insecure
    }

    pub(crate) fn check_completeness(&self) -> Result<()> {
        if self.user_id.is_none() && self.device_key.is_some() {
            return Err(Error::invalid_input(
                "A device key requires a user key or user ID",
            ));
        }
        if self.user_id.is_some() && self.user_key.is_none() && self.device_key.is_none() {
            return Err(Error::invalid_input("A user ID requires a device key"));
        }
        Ok(())
    }
}

impl fmt::Display for DirectorOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let idstr = |id: &Option<Id>| {
            id.as_ref()
                .map(|v| v.to_base58())
                .unwrap_or("N/A".to_string())
        };
        write!(
            f,
            "DirectorOptions {{url:{}, node_id:{}, insecure:{}",
            self.director_url,
            idstr(&self.node_id),
            self.is_insecure()
        )?;

        write!(f, ", user_id: {}", idstr(&self.user_id))?;
        write!(f, ", has_user_private_key:{}", self.user_key.is_some())?;
        write!(f, ", has_device_private_key:{}", self.device_key.is_some())?;

        write!(f, "}}")
    }
}

fn parse_director_url(url: &str) -> Result<Url> {
    let url = Url::parse(url).map_err(|e| Error::invalid_input(e.to_string()))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(Error::invalid_input("Director URL must use http or https"));
    }
    Ok(url)
}
