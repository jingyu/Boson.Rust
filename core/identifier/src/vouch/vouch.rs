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
    fmt,
    hash::{Hash, Hasher},
    str,
    time::SystemTime,
};

use serde::{Deserialize, Serialize};

use boson_api::{signature, utils, CryptoIdentity, Id};

use crate::{
    date::date_opt,
    w3c::VerifiablePresentation as VP,
    Credential, Error, Result, VouchBuilder,
};

#[derive(Debug, Clone, Eq, Serialize, Deserialize)]
pub struct Vouch {
    #[serde(
        rename = "id",
        default,
        skip_serializing_if = "utils::is_default"
    )]
    id: Option<String>,

    #[serde(rename = "t",
        default,
        skip_serializing_if = "utils::is_default"
    )]
    types: Option<Vec<String>>,

    #[serde(rename = "h")]
    holder: Id,

    #[serde(
        rename = "c",
        skip_serializing_if = "Vec::is_empty"
    )]
    credentials: Vec<Credential>,

    #[serde(
        rename = "sat",
        default,
        with = "date_opt",
        skip_serializing_if = "Option::is_none"
    )]
    signed_at: Option<SystemTime>,

    #[serde(
        rename = "sig",
        default,
        with = "utils::bytes",
        skip_serializing_if = "Vec::is_empty"
    )]
    signature: Vec<u8>,

    #[serde(skip)]
    vp: Option<VP>,
}

impl Vouch {
    pub(crate) fn unsigned(
        id: Option<String>,
        types: Option<Vec<String>>,
        holder: Id,
        credentials: Vec<Credential>,
        vp: Option<VP>,
    ) -> Self {
        Self {
            id,
            types,
            holder,
            credentials,
            signed_at: None,
            signature: Vec::new(),
            vp,
        }
    }

    /// Stamps the signing time before the signature is computed.
    pub(crate) fn stamp_signed_at(mut self, signed_at: SystemTime) -> Self {
        self.signed_at = Some(signed_at);
        self
    }

    pub(crate) fn signed(
        mut unsigned: Self,
        signed_at: Option<SystemTime>,
        signature: Option<Vec<u8>>,
    ) -> Self {
        if signed_at.is_some() {
            unsigned.signed_at = signed_at;
        }
        unsigned.signature = signature.unwrap_or_default();
        unsigned
    }

    pub fn id(&self) -> Option<&str> {
        self.id.as_deref()
    }

    pub fn types(&self) -> Vec<&str> {
        self.types
            .as_ref()
            .map(|t| t.iter().map(|v| v.as_str()).collect())
            .unwrap_or_default()
    }

    pub fn holder(&self) -> &Id {
        &self.holder
    }

    pub fn credentials(&self) -> Vec<&Credential> {
        self.credentials.iter().collect()
    }

    pub fn credentials_by_type(&self, credential_type: &str) -> Vec<&Credential> {
        self.credentials
            .iter()
            .filter(|c| c.types().contains(&credential_type))
            .collect()
    }

    pub fn credential(&self, id: &str) -> Option<&Credential> {
        self.credentials.iter().find(|credential| credential.id() == id)
    }

    pub fn credentials_by_id(&self, id: &str) -> Vec<&Credential> {
        self.credentials.iter().filter(|c| c.id() == id).collect()
    }

    pub fn signed_at(&self) -> Option<SystemTime> {
        self.signed_at
    }

    pub fn signature(&self) -> &[u8] {
        &self.signature
    }

    pub fn is_genuine(&self) -> bool {
        if !self.is_envelope_genuine() {
            return false;
        }

        // The envelope is authentic; now require every embedded credential to be genuine too.
        self.credentials.iter().all(Credential::is_genuine)
    }

    pub(crate) fn is_envelope_genuine(&self) -> bool {
        if self.signature.len() != signature::Signature::BYTES {
            return false;
        }

        let public_key = self.holder.to_signature_key();
        if signature::verify(&self.to_sign_data(), &self.signature, &public_key) {
            return true;
        }

        // TO BE REMOVED: fallback to legacy CBOR signature
        signature::verify(&self.to_cbor_sign_data(), &self.signature, &public_key)
    }

    pub fn validate(&self) -> Result<()> {
        if self.signature.is_empty() {
            return Err(Error::invalid_signature("Vouch signature is empty"));
        }

        if self.is_genuine() {
            Ok(())
        } else {
            Err(Error::invalid_signature("Vouch signature is not valid"))
        }
    }

    /// Returns the UTF-8 JSON bytes over which the Vouch signature is computed.
    ///
    /// JSON is used for signing because different CBOR implementations may encode
    /// equivalent presentation data into different byte arrays (for example, Jackson
    /// produces indefinite-length maps, whereas Serde produces definite-length maps).
    pub(crate) fn to_sign_data(&self) -> Vec<u8> {
        let mut unsigned = self.clone();
        unsigned.signature.clear();
        serde_json::to_vec(&unsigned).unwrap_or_default()
    }

    // TO BE REMOVED: fallback for verifying legacy CBOR signatures
    fn to_cbor_sign_data(&self) -> Vec<u8> {
        let mut unsigned = self.clone();
        unsigned.signature.clear();
        serde_cbor::to_vec(&unsigned).unwrap_or_default()
    }

    pub fn vp(&self) -> Option<&VP> {
        self.vp.as_ref()
    }

    pub fn parse(json: &str) -> Result<Self> {
        Self::try_from(json)
    }

    pub fn parse_bytes(cbor: &[u8]) -> Result<Self> {
        Self::try_from(cbor)
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        Ok(serde_cbor::to_vec(self)?)
    }

    pub fn to_pretty_string(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub fn builder(holder: CryptoIdentity) -> VouchBuilder {
        VouchBuilder::new(holder)
    }
}

impl PartialEq for Vouch {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
            && self.types == other.types
            && self.holder == other.holder
            && self.credentials == other.credentials
            && self.signed_at == other.signed_at
            && self.signature == other.signature
    }
}

impl Hash for Vouch {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.id.hash(state);
        self.types.hash(state);
        self.holder.hash(state);
        self.credentials.hash(state);
        self.signed_at.hash(state);
        self.signature.hash(state);
    }
}

impl TryFrom<&str> for Vouch {
    type Error = Error;

    fn try_from(input: &str) -> Result<Self> {
        Ok(serde_json::from_str(input)?)
    }
}

impl str::FromStr for Vouch {
    type Err = Error;

    fn from_str(data: &str) -> Result<Self> {
        Self::try_from(data)
    }
}

impl TryFrom<&[u8]> for Vouch {
    type Error = Error;

    fn try_from(data: &[u8]) -> Result<Self> {
        Ok(serde_cbor::from_slice(data)?)
    }
}

impl From<&Vouch> for Vec<u8> {
    fn from(vouch: &Vouch) -> Self {
        serde_cbor::to_vec(vouch).unwrap()
    }
}

impl fmt::Display for Vouch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        serde_json::to_string(self)
            .map_err(|_| std::fmt::Error)?
            .fmt(f)
    }
}
