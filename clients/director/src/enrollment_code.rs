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

use crate::{Error, Result};

/// Code identifying an enrollment request and the Director it belongs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnrollmentCode {
    request_id: Id,
    node_id: Id,
    url: String,
}

impl EnrollmentCode {
    pub fn of(request_id: Id, node_id: Id, url: impl Into<String>) -> Result<Self> {
        let url = url.into();
        check_url(&url)?;
        Ok(Self {
            request_id,
            node_id,
            url,
        })
    }

    pub fn parse(text: &str) -> Result<Self> {
        let text = text.trim();
        let rest = text
            .strip_prefix("boson:enroll:1:")
            .ok_or_else(|| Error::invalid_input("Not an enrollment code"))?;
        let mut fields = rest.splitn(3, ':');
        let request_id = fields
            .next()
            .ok_or_else(|| Error::invalid_input("Not an enrollment code"))?
            .parse::<Id>()
            .map_err(|_| Error::invalid_input("Not an enrollment code"))?;
        let node_id = fields
            .next()
            .ok_or_else(|| Error::invalid_input("Not an enrollment code"))?
            .parse::<Id>()
            .map_err(|_| Error::invalid_input("Not an enrollment code"))?;
        let url = fields
            .next()
            .ok_or_else(|| Error::invalid_input("Not an enrollment code"))?
            .to_owned();
        check_url(&url)?;
        Ok(Self {
            request_id,
            node_id,
            url,
        })
    }

    pub fn request_id(&self) -> &Id {
        &self.request_id
    }

    pub fn node_id(&self) -> &Id {
        &self.node_id
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn to_supernode_code(&self) -> Result<crate::SuperNodeCode> {
        crate::SuperNodeCode::of(self.node_id, self.url.clone()).map_err(Error::invalid_input)
    }

    pub fn to_super_node_code(&self) -> Result<crate::SuperNodeCode> {
        self.to_supernode_code()
    }

    pub(crate) fn claim_message(&self, signer_id: &Id, nonce: &[u8]) -> Vec<u8> {
        let mut message =
            Vec::with_capacity(ENROLLMENT_CLAIM_PREFIX.len() + 3 * Id::BYTES + nonce.len());
        message.extend_from_slice(ENROLLMENT_CLAIM_PREFIX);
        message.extend_from_slice(self.node_id.as_bytes());
        message.extend_from_slice(self.request_id.as_bytes());
        message.extend_from_slice(signer_id.as_bytes());
        message.extend_from_slice(nonce);
        message
    }
}

impl fmt::Display for EnrollmentCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "boson:enroll:1:{}:{}:{}",
            self.request_id, self.node_id, self.url
        )
    }
}

const ENROLLMENT_CLAIM_PREFIX: &[u8] = b"boson:sig:1:enroll-claim";

fn check_url(url: &str) -> Result<()> {
    let parsed =
        Url::parse(url).map_err(|error| Error::invalid_input(format!("Invalid URL: {error}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(Error::invalid_input("Enrollment URL must use http or https"));
    }
    Ok(())
}
