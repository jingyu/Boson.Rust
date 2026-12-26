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
use serde::Serialize;
use unicode_normalization::UnicodeNormalization;

use boson_api::{unwrap, CryptoIdentity, Identity};

use crate::{
    did_constants as constants,
    proof::{Proof, ProofPurpose, ProofType},
    w3c::{diddoc::Service, DIDDocument, VerifiableCredential as VC},
    BosonIdentityObjectBuilder, Card, Error, Result, VerificationMethod as VM,
};

pub struct DIDDocumentBuilder {
    identity: CryptoIdentity,
    contexts: Vec<String>,
    verification_methods: IndexMap<String, VM>,
    authentications: IndexMap<String, VM>,
    assertions: IndexMap<String, VM>,
    credentials: Vec<VC>,
    services: IndexMap<String, Service>,

    def_method_ref: Option<VM>,
}

impl DIDDocumentBuilder {
    pub(crate) fn new(identity: CryptoIdentity) -> Self {
        let contexts: Vec<String> = vec![
            constants::W3C_DID_CONTEXT,
            constants::BOSON_DID_CONTEXT,
            constants::W3C_ED25519_CONTEXT,
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();

        let mut builder = Self {
            identity,
            contexts,
            verification_methods: IndexMap::new(),
            authentications: IndexMap::new(),
            assertions: IndexMap::new(),
            credentials: Vec::new(),
            services: IndexMap::new(),
            def_method_ref: None,
        };

        let def_method = VM::default_entity(builder.identity().id());
        let def_method_ref = def_method.to_reference();

        builder
            .with_verification_method(def_method)
            .with_authentication(def_method_ref.clone())
            .with_assertion(def_method_ref.clone());

        builder.def_method_ref = Some(def_method_ref);
        builder
    }

    pub fn with_context(&mut self, context: &str) -> Result<&mut Self> {
        if context.is_empty() {
            return Err(Error::invalid_input("Context cannot be empty"));
        }
        let normalized = context.nfc().collect::<String>();
        if !self.contexts.contains(&normalized) {
            self.contexts.push(normalized);
        }
        Ok(self)
    }

    pub fn with_contexts(&mut self, contexts: Vec<&str>) -> Result<&mut Self> {
        if contexts.is_empty() {
            return Ok(self);
        }
        for context in contexts {
            if context.is_empty() {
                continue;
            }
            let normalized = context.nfc().collect::<String>();
            if !self.contexts.contains(&normalized) {
                self.contexts.push(normalized);
            }
        }
        Ok(self)
    }

    fn with_verification_method(&mut self, vm: VM) -> &mut Self {
        self.verification_methods.insert(vm.id().to_string(), vm);
        self
    }

    fn with_authentication(&mut self, mut vm: VM) -> &mut Self {
        if vm.is_reference() {
            let Some(VM::Entity(existing)) = self.verification_methods.get(vm.id()) else {
                return self;
            };
            _ = vm.update_reference(existing.clone());
            self.authentications.insert(vm.id().to_string(), vm);
        } else {
            self.with_verification_method(vm.clone());
            self.authentications.insert(vm.id().to_string(), vm.to_reference());
        }
        self
    }

    fn with_assertion(&mut self, mut vm: VM) -> &mut Self {
        if vm.is_reference() {
            let Some(VM::Entity(existing)) = self.verification_methods.get(vm.id()) else {
                return self;
            };
            _ = vm.update_reference(existing.clone());
            self.assertions.insert(vm.id().to_string(), vm);
        } else {
            self.with_verification_method(vm.clone());
            self.assertions.insert(vm.id().to_string(), vm.to_reference());
        }
        self
    }

    pub fn with_credential(&mut self, vc: VC) -> Result<&mut Self> {
        if vc.subject().id() != self.identity.id() {
            return Err(Error::invalid_input("VC subject does not match identity"));
        }
        self.credentials.push(vc);
        Ok(self)
    }

    pub fn with_credentials(&mut self, vcs: Vec<VC>) -> Result<&mut Self> {
        for vc in &vcs {
            if vc.subject().id() != self.identity.id() {
                return Err(Error::invalid_input(
                    "The subject of one VC does not match identity",
                ));
            }
            self.credentials.push(vc.clone());
        }
        Ok(self)
    }

    pub fn with_credential_by_claims<T>(
        &mut self,
        id: &str,
        credential_type: &str,
        contexts: Vec<&str>,
        claims: HashMap<&str, T>,
    ) -> Result<&mut Self>
    where
        T: Serialize,
    {
        if credential_type.is_empty() {
            return Err(Error::invalid_input("Credential type cannot be empty"));
        }

        self.with_credential(
            VC::builder(self.identity.clone())
                .with_id(id)?
                .with_types(credential_type, contexts)?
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
        T: Serialize,
    {
        let did_url = Self::normalize_subject_id(self.identity.id(), id)?;

        if service_type.is_empty() {
            return Err(Error::invalid_input("Service type cannot be empty"));
        }
        if endpoint.is_empty() {
            return Err(Error::invalid_input("Service endpoint cannot be empty"));
        }

        if properties.contains_key("id")
            || properties.contains_key("type")
            || properties.contains_key("serviceEndpoint")
        {
            return Err(Error::invalid_input(
                "Service properties cannot contain 'id', 'type' or 'serviceEndpoint'",
            ));
        }

        let mut normalized_properties = serde_json::Map::new();
        for (k, v) in properties {
            normalized_properties.insert(Self::normalize_str(k), Self::normalize_value(&v)?);
        }

        let canonical_id = did_url.to_string();
        let service = Service::new(
            canonical_id.clone(),
            Self::normalize_str(service_type),
            Self::normalize_str(endpoint),
            normalized_properties,
        );

        self.services.insert(canonical_id, service);
        Ok(self)
    }

    pub fn build(&self) -> Result<DIDDocument> {
        BosonIdentityObjectBuilder::build(self)
    }
}

impl BosonIdentityObjectBuilder for DIDDocumentBuilder {
    type BosonIdentityObject = DIDDocument;

    fn identity(&self) -> &CryptoIdentity {
        &self.identity
    }

    fn build(&self) -> Result<Self::BosonIdentityObject> {
        let unsigned = DIDDocument::unsigned(
            self.contexts.clone(),
            *self.identity.id(),
            self.verification_methods.values().cloned().collect(),
            self.authentications.values().cloned().collect(),
            self.assertions.values().cloned().collect(),
            self.credentials.clone(),
            self.services.values().cloned().collect(),
        );

        let signed_at = Self::now();
        let signature = self.identity.sign(
            &Card::signed(unsigned.to_unsigned_boson_card(), Some(signed_at), None).to_sign_data(),
        )?;
        let proof = Proof::new(
            ProofType::Ed25519Signature2020,
            signed_at,
            unwrap!(self.def_method_ref).clone(),
            ProofPurpose::AssertionMethod,
            signature,
        );
        Ok(DIDDocument::signed(unsigned, Some(proof)))
    }
}
