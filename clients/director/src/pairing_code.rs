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

use base64::Engine as _;
use std::fmt;

use crate::*;
use boson_api::cryptobox;

/// Code shown to a user to approve a new device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingCode {
    registration_id: String,
    public_key: Vec<u8>,
}

impl PairingCode {
    pub const NAMESPACE: &'static str = "pair";
    pub const VERSION: u32 = 1;

    pub(crate) fn new(registration_id: String, public_key: Vec<u8>) -> Self {
        Self {
            registration_id,
            public_key,
        }
    }

    pub fn parse(text: &str) -> Result<Self> {
        let text = text.trim();
        let (registration_id, encoded_key) = if let Some(rest) = text.strip_prefix("boson:pair:1:")
        {
            let (registration_id, encoded_key) = rest
                .split_once(':')
                .ok_or_else(|| Error::invalid_input("Not a pairing code"))?;
            (registration_id.to_owned(), encoded_key)
        } else if let Some(rest) = text.strip_prefix("bosonpair:1:") {
            let (registration_id, encoded_key) = rest
                .split_once(':')
                .ok_or_else(|| Error::invalid_input("Not a pairing code"))?;
            (registration_id.to_owned(), encoded_key)
        } else {
            return Err(Error::invalid_input("Not a pairing code"));
        };
        let public_key =
            decode_b64url(encoded_key).map_err(|_| Error::invalid_input("Not a pairing code"))?;
        cryptobox::PublicKey::try_from(public_key.as_slice())
            .map_err(|_| Error::invalid_input("Not a pairing code"))?;
        Ok(Self {
            registration_id,
            public_key,
        })
    }

    pub fn registration_id(&self) -> &str {
        &self.registration_id
    }

    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }
}

impl AsRef<str> for PairingCode {
    fn as_ref(&self) -> &str {
        &self.registration_id
    }
}

impl fmt::Display for PairingCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "boson:pair:1:{}:{}",
            self.registration_id,
            base64url(&self.public_key)
        )
    }
}

fn decode_b64url(value: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(value.trim_end_matches('='))
        .map_err(|error| Error::invalid_input(format!("Invalid base64url data: {error}")))
}
