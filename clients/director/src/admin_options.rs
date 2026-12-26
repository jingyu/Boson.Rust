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
pub struct AdminOptions {
    director_url: Url,
    insecure: bool,
    node_id: Option<Id>,
    user_id: Option<Id>,
    user_key: Option<KeyPair>,
    access_token: Option<String>,
}

impl fmt::Debug for AdminOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminOptions")
            .field("director_url", &self.director_url)
            .field("node_id", &self.node_id)
            .field("user_id", &self.user_id)
            .field("has_user_key", &self.user_key.is_some())
            .field("has_access_token", &self.access_token.is_some())
            .finish()
    }
}

impl AdminOptions {
    pub fn new(url: impl AsRef<str>) -> Result<Self> {
        Ok(Self {
            director_url: parse_director_url(url.as_ref())?,
            insecure: false,
            node_id: None,
            user_id: None,
            user_key: None,
            access_token: None,
        })
    }

    pub fn with_director_url(mut self, url: impl AsRef<str>) -> Result<Self> {
        self.director_url = parse_director_url(url.as_ref())?;
        Ok(self)
    }

    pub fn with_node_id(mut self, node_id: Id) -> Self {
        self.node_id = Some(node_id);
        self
    }

    pub fn with_insecure(mut self, insecure: bool) -> Self {
        self.insecure = insecure;
        self
    }

    pub fn with_user_id(mut self, user_id: Id) -> Self {
        self.user_id = Some(user_id);
        self.user_key = None;
        self.access_token = None;
        self
    }

    pub fn with_user_private_key(self, key: PrivateKey) -> Self {
        self.with_user_keypair(KeyPair::from(key))
    }

    pub fn with_user_private_key_str(self, key: &str) -> Result<Self> {
        let key = PrivateKey::try_from(key)?;
        Ok(self.with_user_private_key(key))
    }

    pub fn with_user_private_key_bytes(self, key: &[u8]) -> Result<Self> {
        let key = PrivateKey::try_from(key)?;
        Ok(self.with_user_private_key(key))
    }

    pub fn with_user_keypair(mut self, key: KeyPair) -> Self {
        self.user_id = Some(Id::from(key.public_key()));
        self.user_key = Some(key);
        self.access_token = None;
        self
    }

    /// Uses a pre-issued access token for the given user, without signing tokens locally.
    pub fn with_access_token(mut self, user_id: Id, access_token: impl Into<String>) -> Self {
        self.user_id = Some(user_id);
        self.user_key = None;
        self.access_token = Some(access_token.into());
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

    pub fn user_key(&self) -> Option<&KeyPair> {
        self.user_key.as_ref()
    }

    pub fn access_token(&self) -> Option<&str> {
        self.access_token.as_deref()
    }

    pub fn is_insecure(&self) -> bool {
        self.insecure
    }

    pub(crate) fn check_completeness(&self) -> Result<()> {
        if self.access_token.is_some() {
            if self.user_key.is_some() {
                return Err(Error::invalid_input(
                    "Set the user key or an access token, not both",
                ));
            }
            if self.user_id.is_none() {
                return Err(Error::invalid_input("An access token requires a user ID"));
            }
            return Ok(());
        }
        if self.user_key.is_none() {
            return Err(Error::invalid_input("userKey must be set"));
        }
        Ok(())
    }
}

fn parse_director_url(url: &str) -> Result<Url> {
    let url = Url::parse(url)
        .map_err(|error| Error::invalid_input(format!("Invalid Director URL: {error}")))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(Error::invalid_input("Director URL must use http or https"));
    }
    if url.host_str().is_none() {
        return Err(Error::invalid_input("Director URL must have a host"));
    }
    Ok(url)
}
