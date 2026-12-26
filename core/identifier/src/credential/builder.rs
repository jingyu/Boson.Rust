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

use crate::{BosonIdentityObjectBuilder, Credential, Error, Result};

#[derive(Default)]
pub struct CredentialBuilder {
    identity: CryptoIdentity,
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

impl CredentialBuilder {
    pub(crate) fn new(issuer: CryptoIdentity) -> Self {
        Self {
            identity: issuer,
            ..Self::default()
        }
    }

    pub fn with_id(&mut self, id: &str) -> &mut Self {
        if !id.is_empty() {
            self.id = Some(id.nfc().collect::<String>());
        }
        self
    }

    pub fn with_type(&mut self, credential_type: &str) -> &mut Self {
        if credential_type.is_empty() {
            return self;
        }

        let t = credential_type.nfc().collect::<String>();
        if !self.types.contains(&t) {
            self.types.push(t);
        }
        self
    }

    pub fn with_types(&mut self, types: Vec<&str>) -> &mut Self {
        for t in types {
            if t.is_empty() {
                continue;
            }

            let t = t.nfc().collect::<String>();
            if self.types.contains(&t) {
                continue;
            }
            self.types.push(t);
        }
        self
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

    pub fn build(&self) -> Result<Credential> {
        BosonIdentityObjectBuilder::build(self)
    }
}

impl BosonIdentityObjectBuilder for CredentialBuilder {
    type BosonIdentityObject = Credential;

    fn identity(&self) -> &CryptoIdentity {
        &self.identity
    }

    fn build(&self) -> Result<Self::BosonIdentityObject> {
        if let Some(err) = self.claim_error.as_ref() {
            return Err(Error::invalid_input(err.clone()));
        }
        if self.id.as_ref().map_or(true, |v| v.is_empty()) {
            return Err(Error::invalid_input("Id cannot be empty"));
        }
        if self.claims.is_empty() {
            return Err(Error::invalid_input("Claims cannot be empty"));
        }
        if self.claims.keys().any(|key| key.is_empty()) {
            return Err(Error::invalid_input("Claim name cannot be empty"));
        }
        if self.claims.contains_key("id") {
            return Err(Error::invalid_input(
                "Claims must not contain the reserved key: id",
            ));
        }

        let id = *self.identity.id();
        let types = if self.types.is_empty() {
            None
        } else {
            Some(self.types.clone())
        };
        let signed_at = Self::now();
        let unsigned = Credential::unsigned(
            self.id.as_ref().unwrap().clone(),
            types,
            self.name.clone(),
            self.description.clone(),
            Some(id),
            self.valid_from,
            self.valid_until,
            self.subject.unwrap_or(id),
            self.claims.clone(),
            None,
        )
        .stamp_signed_at(signed_at);

        let signature = self.identity.sign(&unsigned.to_sign_data())?;
        Ok(Credential::signed(unsigned, None, Some(signature)))
    }
}
