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

use boson_api::Id;

use crate::{options::DirectorOptions, Error, Result};

/// Options for constructing a [`GuestClient`](crate::GuestClient).
///
/// A guest has no user or device identity. It talks to the public Director API, so only the
/// Director URL and optional node identity (for TLS pinning) are required.
#[derive(Clone)]
pub struct GuestOptions {
    director_url: Url,
    node_id: Option<Id>,
    insecure: bool,
}

impl fmt::Debug for GuestOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuestOptions")
            .field("director_url", &self.director_url)
            .field("node_id", &self.node_id)
            .field("insecure", &self.insecure)
            .finish()
    }
}

impl GuestOptions {
    pub fn new(url: impl AsRef<str>) -> Result<Self> {
        Ok(Self {
            director_url: parse_director_url(url.as_ref())?,
            node_id: None,
            insecure: false,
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

    pub fn director_url(&self) -> &Url {
        &self.director_url
    }

    pub fn node_id(&self) -> Option<&Id> {
        self.node_id.as_ref()
    }

    pub fn is_insecure(&self) -> bool {
        self.insecure
    }

    /// Converts the Director URL, node pin and transport mode into authenticated-client options.
    ///
    /// The authenticated identity is supplied separately because the guest itself has none.
    pub(crate) fn authenticated_options(
        &self,
        user_id: Id,
        device_key: boson_api::signature::KeyPair,
    ) -> Result<DirectorOptions> {
        let mut options = DirectorOptions::new(self.director_url.as_str())?
            .with_user_id(user_id)
            .with_device_keypair(device_key)
            .with_insecure(self.insecure);
        if let Some(node_id) = self.node_id {
            options = options.with_node_id(node_id);
        }
        Ok(options)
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
