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

use std::{collections::HashMap, time::SystemTime};

use serde_json::{Map, Value};
use unicode_normalization::UnicodeNormalization;

use boson_api::{CryptoIdentity, Id, Identity};

use crate::{
    constants,
    proof::{ProofPurpose, ProofType},
    w3c::VerifiableCredential,
    BosonIdentityObjectBuilder, DIDUrl, Error, Proof, Result, VerificationMethod,
};

pub struct VerifiableCredentialBuilder {
    issuer: CryptoIdentity,
    contexts: Vec<String>,
    id: Option<String>,
    types: Vec<String>,
    name: Option<String>,
    description: Option<String>,
    valid_from: Option<SystemTime>,
    valid_until: Option<SystemTime>,
    subject: Option<Id>,
    claims: Map<String, Value>,
    claim_error: Option<String>,
}

impl VerifiableCredentialBuilder {
    pub(crate) fn new(issuer: CryptoIdentity) -> Self {
        let types: Vec<String> = vec![constants::DEFAULT_VC_TYPE]
            .iter()
            .map(|s| s.nfc().collect::<String>())
            .collect();

        let contexts: Vec<String> = vec![
            constants::W3C_VC_CONTEXT,
            constants::BOSON_VC_CONTEXT,
            constants::W3C_ED25519_CONTEXT,
        ]
        .iter()
        .map(|s| s.nfc().collect::<String>())
        .collect();

        Self {
            issuer,
            contexts,
            id: None,
            types,
            name: None,
            description: None,
            valid_from: None,
            valid_until: None,
            subject: None,
            claims: Map::new(),
            claim_error: None,
        }
    }

    pub fn with_id(&mut self, id: &str) -> Result<&mut Self> {
        if id.is_empty() {
            return Err(Error::invalid_input("Credential Id cannot be empty"));
        }

        if id.starts_with(constants::DID_SUFFIXED_SCHEME) {
            let url = id.parse::<DIDUrl>()?;

            if url.fragment().is_none() {
                return Err(Error::invalid_did_url("Id must have a fragment part"));
            }
        }

        self.id = Some(id.nfc().collect::<String>());
        Ok(self)
    }

    pub fn with_type(&mut self, credential_type: &str, context: &str) -> Result<&mut Self> {
        if credential_type.is_empty() {
            return Err(Error::invalid_input("Credential type cannot be empty"));
        }

        let t = credential_type.nfc().collect::<String>();
        if !self.types.contains(&t) {
            self.types.push(t);
        }

        if context.is_empty() {
            return Ok(self);
        }

        let ctx = context.nfc().collect::<String>();
        if !self.contexts.contains(&ctx) {
            self.contexts.push(ctx);
        }

        Ok(self)
    }

    pub fn with_types(&mut self, credential_type: &str, contexts: Vec<&str>) -> Result<&mut Self> {
        if credential_type.is_empty() {
            return Err(Error::invalid_input("Credential type cannot be empty"));
        }

        let t = credential_type.nfc().collect::<String>();
        if !self.types.contains(&t) {
            self.types.push(t);
        }

        for ctx in contexts {
            if ctx.is_empty() {
                continue;
            }
            let ctx = ctx.nfc().collect::<String>();
            if self.contexts.contains(&ctx) {
                continue;
            }
            self.contexts.push(ctx);
        }
        Ok(self)
    }

    pub fn with_name(&mut self, name: &str) -> &mut Self {
        if name.is_empty() {
            return self;
        }

        self.name = Some(name.nfc().collect::<String>());
        self
    }

    pub fn with_description(&mut self, description: &str) -> &mut Self {
        if description.is_empty() {
            return self;
        }

        self.description = Some(description.nfc().collect::<String>());
        self
    }

    pub fn with_valid_from(&mut self, valid_from: SystemTime) -> &mut Self {
        self.valid_from = Some(Self::trim_millis(valid_from));
        self
    }

    pub fn with_valid_until(&mut self, valid_until: SystemTime) -> &mut Self {
        self.valid_until = Some(Self::trim_millis(valid_until));
        self
    }

    pub fn with_subject(&mut self, subject: Id) -> &mut Self {
        self.subject = Some(subject);
        self
    }

    pub fn with_claim<T>(&mut self, name: &str, value: T) -> &mut Self
    where
        T: serde::Serialize,
    {
        if name.is_empty() {
            return self;
        }

        let key = Self::normalize_str(name);
        if !self.claims.contains_key(&key) {
            match Self::normalize_value(&value) {
                Ok(val) => {
                    self.claims.insert(key, val);
                }
                Err(err) => {
                    if self.claim_error.is_none() {
                        self.claim_error = Some(err.to_string());
                    }
                }
            }
        }
        self
    }

    pub fn with_claims<T>(&mut self, claims: HashMap<&str, T>) -> &mut Self
    where
        T: serde::Serialize,
    {
        if claims.is_empty() {
            return self;
        }

        for (k, v) in claims {
            let key = Self::normalize_str(k);
            if !self.claims.contains_key(&key) {
                match Self::normalize_value(&v) {
                    Ok(val) => {
                        self.claims.insert(key, val);
                    }
                    Err(err) => {
                        if self.claim_error.is_none() {
                            self.claim_error = Some(err.to_string());
                        }
                    }
                }
            }
        }
        self
    }

    pub fn build(&self) -> Result<VerifiableCredential> {
        BosonIdentityObjectBuilder::build(self)
    }
}

impl BosonIdentityObjectBuilder for VerifiableCredentialBuilder {
    type BosonIdentityObject = VerifiableCredential;

    fn identity(&self) -> &CryptoIdentity {
        &self.issuer
    }

    fn build(&self) -> Result<Self::BosonIdentityObject> {
        if let Some(err) = self.claim_error.as_ref() {
            return Err(Error::invalid_input(err.clone()));
        }
        let Some(id) = self.id.as_ref() else {
            return Err(Error::invalid_input("VC Id cannot be empty"));
        };
        if id.is_empty() {
            return Err(Error::invalid_input("VC Id cannot be empty"));
        }
        if self.claims.is_empty() {
            return Err(Error::invalid_input("VC Claims can not be empty"));
        }
        if self.claims.keys().any(|key| key.is_empty()) {
            return Err(Error::invalid_input("Claim name cannot be empty"));
        }
        if self.claims.contains_key("id") {
            return Err(Error::invalid_input(
                "Claims must not contain the reserved key: id",
            ));
        }

        let did_url = if id.starts_with(constants::DID_SUFFIXED_SCHEME) {
            let url = id.parse::<DIDUrl>()?;
            if url.fragment().is_none() {
                return Err(Error::invalid_did_url("VC Id must have a fragment part"));
            }
            url
        } else {
            DIDUrl::new(
                self.subject.as_ref().unwrap_or(self.issuer.id()),
                None,
                None,
                Some(id),
            )
        };

        let unsigned = Self::BosonIdentityObject::unsigned(
            self.contexts.clone(),
            did_url.to_string(),
            self.types.clone(),
            self.name.clone(),
            self.description.clone(),
            *self.issuer.id(),
            self.valid_from,
            self.valid_until,
            self.subject,
            self.claims.clone(),
        );

        let signed_at = VerifiableCredentialBuilder::now();
        let view = unsigned
            .to_unsigned_boson_credential()
            .stamp_signed_at(signed_at);
        let signature = self.identity().sign(&view.to_sign_data())?;
        let proof = Proof::new(
            ProofType::Ed25519Signature2020,
            signed_at,
            VerificationMethod::default_reference(self.identity().id()),
            ProofPurpose::AssertionMethod,
            signature,
        );

        Ok(Self::BosonIdentityObject::signed(unsigned, proof))
    }
}
