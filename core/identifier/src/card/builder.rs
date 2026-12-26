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

use std::collections::HashMap;

use indexmap::IndexMap;
use serde_json::Map;

use boson_api::{CryptoIdentity, Identity};

use crate::{card::Service, BosonIdentityObjectBuilder, Card, Credential, Error, Result};

pub struct CardBuilder {
    identity: CryptoIdentity,
    credentials: IndexMap<String, Credential>,
    services: IndexMap<String, Service>,
}

impl CardBuilder {
    pub(crate) fn new(identity: CryptoIdentity) -> Self {
        Self {
            identity,
            credentials: IndexMap::new(),
            services: IndexMap::new(),
        }
    }

    pub fn with_credential(&mut self, credential: Credential) -> Result<&mut Self> {
        if credential.subject().id() != self.identity.id() {
            return Err(Error::invalid_input(
                "Credential subject does not match identity",
            ));
        }

        self.credentials
            .insert(credential.id().to_string(), credential);
        Ok(self)
    }

    pub fn with_credentials(&mut self, credentials: Vec<Credential>) -> Result<&mut Self> {
        if credentials.is_empty() {
            return Ok(self);
        }
        for credential in &credentials {
            if credential.subject().id() != self.identity.id() {
                return Err(Error::invalid_input(
                    "The subject of one Credential does not match identity",
                ));
            }
        }

        for credential in credentials {
            self.credentials
                .insert(credential.id().to_string(), credential);
        }
        Ok(self)
    }

    pub fn with_credential_by_claims<T>(
        &mut self,
        id: &str,
        credential_type: &str,
        claims: HashMap<&str, T>,
    ) -> Result<&mut Self>
    where
        T: serde::Serialize,
    {
        if claims.is_empty() {
            return Err(Error::invalid_input("Claims cannot be empty"));
        }
        self.with_credential(
            Credential::builder(self.identity.clone())
                .with_id(id)
                .with_type(credential_type)
                .with_claims(claims)
                .build()?,
        )
    }

    pub fn with_service<T>(
        &mut self,
        id: &str,
        service_type: &str,
        endpoint: &str,
        properties: HashMap<&str, T>,
    ) -> Result<&mut Self>
    where
        T: serde::Serialize,
    {
        if id.is_empty() || service_type.is_empty() || endpoint.is_empty() {
            return Err(Error::invalid_input(
                "Service id, type and endpoint cannot be empty",
            ));
        }
        if properties
            .keys()
            .any(|key| matches!(*key, "id" | "t" | "e"))
        {
            return Err(Error::invalid_input(
                "Service properties must not contain reserved keys: id, t, e",
            ));
        }

        let mut map = Map::new();
        for (k, v) in properties {
            map.insert(Self::normalize_str(k), Self::normalize_value(&v)?);
        }

        let normalized_id = Self::normalize_str(id);
        self.services.insert(
            normalized_id.clone(),
            Service::new(
                normalized_id,
                Self::normalize_str(service_type),
                Self::normalize_str(endpoint),
                map,
            ),
        );
        Ok(self)
    }

    pub fn build(&self) -> Result<Card> {
        BosonIdentityObjectBuilder::build(self)
    }
}

impl BosonIdentityObjectBuilder for CardBuilder {
    type BosonIdentityObject = Card;

    fn identity(&self) -> &CryptoIdentity {
        &self.identity
    }

    fn build(&self) -> Result<Self::BosonIdentityObject> {
        let creds = if self.credentials.is_empty() {
            None
        } else {
            Some(self.credentials.values().cloned().collect())
        };
        let services = if self.services.is_empty() {
            None
        } else {
            Some(self.services.values().cloned().collect())
        };

        let unsigned = Card::unsigned(*self.identity.id(), creds, services, None);

        let signed_at = Some(Self::now());
        let unsigned = Card::signed(unsigned, signed_at, None);
        let signature = self.identity.sign(&unsigned.to_sign_data())?;
        Ok(Card::signed(unsigned, signed_at, Some(signature)))
    }
}
