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
    collections::HashMap,
    fmt,
    hash::{Hash, Hasher},
    str::FromStr,
};

use serde::{Deserialize, Serialize};

use boson_api::{utils, CryptoIdentity, Id};

use crate::{
    did_constants as constants,
    proof::{Proof, ProofPurpose, ProofType},
    w3c::{
        VerifiableCredential as VC,
        VerifiablePresentationBuilder as VPBuilder,
    },
    DIDUrl, Error, Result, VerificationMethod, Vouch,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiablePresentation {
    #[serde(
        rename = "@context",
        default,
        skip_serializing_if = "utils::is_default"
    )]
    contexts: Option<Vec<String>>,

    #[serde(
        rename = "id",
        default,
        skip_serializing_if = "utils::is_default"
    )]
    id: Option<String>,

    #[serde(
        rename = "type",
        default,
        skip_serializing_if = "utils::is_default"
    )]
    types: Option<Vec<String>>,

    #[serde(
        rename = "holder",
        with = "crate::w3c::format::did_id"
    )]
    holder: Id,

    #[serde(rename = "verifiableCredential")]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    credentials: Vec<VC>,

    #[serde(
        rename = "proof",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    proof: Option<Proof>,
}

impl VerifiablePresentation {
    pub(crate) fn unsigned(
        contexts: Vec<String>,
        id: Option<String>,
        types: Vec<String>,
        holder: Id,
        credentials: Vec<VC>,
    ) -> Self {
        let contexts = match contexts.is_empty() {
            true => None,
            false => Some(contexts),
        };
        let types = match types.is_empty() {
            true => None,
            false => Some(types),
        };
        Self {
            contexts,
            id,
            types,
            holder,
            credentials,
            proof: None,
        }
    }

    pub(crate) fn signed(mut unsigned: Self, proof: Option<Proof>) -> Self {
        unsigned.proof = proof;
        unsigned
    }

    pub fn from_vouch(vouch: &Vouch) -> Self {
        Self::from_vouch_with_type_contexts(vouch, HashMap::new())
    }

    pub fn from_vouch_with_type_contexts(
        vouch: &Vouch,
        type_contexts: HashMap<&str, Vec<String>>,
    ) -> Self {
        if let Some(vp) = vouch.vp() {
            return vp.clone();
        }

        let mut types: Vec<&str> = vec![constants::DEFAULT_VP_TYPE];
        let mut contexts: Vec<&str> = vec![
            constants::W3C_VC_CONTEXT,
            constants::BOSON_VC_CONTEXT,
            constants::W3C_ED25519_CONTEXT,
        ];

        for t in vouch.types() {
            if t == constants::DEFAULT_VP_TYPE {
                continue; // skip default VP type
            }
            types.push(t);

            let Some(ctxs) = type_contexts.get(t) else {
                continue;
            };

            for ctxt in ctxs {
                if !contexts.contains(&ctxt.as_str()) {
                    contexts.push(ctxt.as_str());
                };
            }
        }

        let id = if let Some(id) = vouch.id() {
            let did_url = DIDUrl::new(vouch.holder(), None, None, Some(id));
            Some(did_url.to_string())
        } else {
            None
        };

        let vc_type_contexts: HashMap<&str, Vec<&str>> = type_contexts
            .iter()
            .map(|(k, v)| (*k, v.iter().map(String::as_str).collect()))
            .collect();
        let credentials = vouch
            .credentials()
            .iter()
            .map(|c| VC::from_cred_with_type_contexts(c, Some(vc_type_contexts.clone())))
            .collect::<Vec<_>>();

        let proof = Proof::new(
            ProofType::Ed25519Signature2020,
            vouch.signed_at().unwrap(),
            VerificationMethod::default_reference(vouch.holder()),
            ProofPurpose::AssertionMethod,
            vouch.signature().to_vec(),
        );

        Self {
            contexts: Some(contexts.iter().map(|s| s.to_string()).collect()),
            id,
            types: Some(types.iter().map(|t| t.to_string()).collect()),
            holder: *vouch.holder(),
            credentials,
            proof: Some(proof),
        }
    }

    pub fn contexts(&self) -> Vec<&str> {
        self.contexts
            .as_ref()
            .map(|v| v.iter().map(|c| c.as_str()).collect())
            .unwrap_or_default()
    }

    pub fn id(&self) -> Option<&str> {
        self.id.as_deref()
    }

    pub fn types(&self) -> Vec<&str> {
        self.types
            .as_ref()
            .map(|v| v.iter().map(|t| t.as_str()).collect())
            .unwrap_or_default()
    }

    pub fn holder(&self) -> &Id {
        &self.holder
    }

    pub fn credentials(&self) -> Vec<&VC> {
        self.credentials.iter().collect()
    }

    pub fn credentials_by_type(&self, credential_type: &str) -> Vec<&VC> {
        self.credentials
            .iter()
            .filter(|vc| vc.types().contains(&credential_type))
            .collect()
    }

    pub fn credential(&self, id: &str) -> Option<&VC> {
        let did_url = if id.starts_with(constants::DID_SUFFIXED_SCHEME) {
            id.parse::<DIDUrl>().ok()?
        } else {
            DIDUrl::new(self.holder(), None, None, Some(id))
        };
        self.credential_by_didurl(&did_url)
    }

    pub fn credential_by_didurl(&self, id: &DIDUrl) -> Option<&VC> {
        self.credentials
            .iter()
            .find(|&vc| vc.id() == &id.to_string())
    }

    pub fn proof(&self) -> Option<&Proof> {
        self.proof.as_ref()
    }

    pub fn validate(&self) -> Result<()> {
        if self.is_genuine() {
            Ok(())
        } else {
            Err(Error::invalid_signature("VP signature is not valid"))
        }
    }

    pub fn is_genuine(&self) -> bool {
        let Some(proof) = self.proof.as_ref() else {
            return false;
        };
        if !proof.is_valid_for(&self.holder) {
            return false;
        }
        if let Some(id) = self.id.as_deref() {
            let Ok(url) = id.parse::<DIDUrl>() else {
                return false;
            };
            if url.fragment().is_none() {
                return false;
            }
        }
        if !self.to_vouch().is_envelope_genuine() {
            return false;
        }

        // The envelope is authentic; now require every embedded credential to be genuine too.
        self.credentials.iter().all(VC::is_genuine)
    }

    pub fn to_unsigned_boson_vouch(&self) -> Vouch {
        let id = self.id.as_ref().map(|id| {
            id.parse::<DIDUrl>()
                .ok()
                .and_then(|u| u.fragment().map(|f| f.to_string()))
                .unwrap_or_else(|| id.clone())
        });
        let types = self.types.as_ref().and_then(|t| {
            let filtered: Vec<String> = t
                .iter()
                .filter(|t| t.as_str() != constants::DEFAULT_VP_TYPE)
                .cloned()
                .collect();
            (!filtered.is_empty()).then_some(filtered)
        });

        Vouch::unsigned(
            id,
            types,
            self.holder,
            self.credentials
                .iter()
                .map(|c| c.to_boson_credential())
                .collect(),
            Some(self.clone()),
        )
    }

    pub fn to_vouch(&self) -> Vouch {
        self.to_boson_vouch()
    }

    pub fn to_boson_vouch(&self) -> Vouch {
        Vouch::signed(
            self.to_unsigned_boson_vouch(),
            self.proof.as_ref().map(|p| p.created()),
            self.proof.as_ref().map(|p| p.proof_value().to_vec()),
        )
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

    pub fn builder(holder: CryptoIdentity) -> VPBuilder {
        VPBuilder::new(holder)
    }
}

impl TryFrom<&str> for VerifiablePresentation {
    type Error = Error;

    fn try_from(data: &str) -> Result<Self> {
        Ok(serde_json::from_str(data)?)
    }
}

impl FromStr for VerifiablePresentation {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::try_from(s)
    }
}

impl TryFrom<&[u8]> for VerifiablePresentation {
    type Error = Error;

    fn try_from(data: &[u8]) -> Result<Self> {
        Ok(serde_cbor::from_slice(data)?)
    }
}

impl From<&VerifiablePresentation> for Vec<u8> {
    fn from(vp: &VerifiablePresentation) -> Self {
        serde_cbor::to_vec(&vp).unwrap()
    }
}

impl From<&VerifiablePresentation> for Vouch {
    fn from(vp: &VerifiablePresentation) -> Self {
        vp.to_boson_vouch()
    }
}

impl From<&Vouch> for VerifiablePresentation {
    fn from(vouch: &Vouch) -> Self {
        Self::from_vouch(&vouch)
    }
}

impl fmt::Display for VerifiablePresentation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        serde_json::to_string(self).map_err(|_| fmt::Error)?.fmt(f)
    }
}

impl Hash for VerifiablePresentation {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.id.hash(state);
        self.contexts.hash(state);
        self.types.hash(state);
        for credential in self.credentials.iter() {
            credential.hash(state);
        }
    }
}
