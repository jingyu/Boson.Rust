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

use boson_api::Id;
use url::Url;

use crate::{Error, Result};

/// Options for the OAuth sign-in session client.
#[derive(Clone)]
pub struct OAuthOptions {
    director_url: Url,
    node_id: Option<Id>,
    insecure: bool,
    session_token: String,
}

impl fmt::Debug for OAuthOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthOptions")
            .field("director_url", &self.director_url)
            .field("node_id", &self.node_id)
            .field("insecure", &self.insecure)
            .field("has_session_token", &!self.session_token.is_empty())
            .finish()
    }
}

impl OAuthOptions {
    pub fn new(director_url: impl AsRef<str>) -> Result<Self> {
        Ok(Self {
            director_url: parse_director_url(director_url.as_ref())?,
            node_id: None,
            insecure: false,
            session_token: String::new(),
        })
    }

    /// Convenience constructor for code that already has both the URL and the session token.
    pub fn new_with_token(
        director_url: impl AsRef<str>,
        session_token: impl Into<String>,
    ) -> Result<Self> {
        Ok(Self::new(director_url)?.with_session_token(session_token))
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

    pub fn with_session_token(mut self, session_token: impl Into<String>) -> Self {
        self.session_token = session_token.into();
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

    pub fn session_token(&self) -> &str {
        &self.session_token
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
