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

use std::{fmt, hash};
use serde::{Serialize, Deserialize};
use serde_cbor::Value;

use boson_api::{utils, CryptoIdentity, Id, Identity};
use crate::{Error, Result};
use crate::internal::PhotonContact;

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct OpaqueContact {
    #[serde(rename = "id", with = "utils::id")]
    id: Id,

    #[serde(rename = "v")]
    revision: i32,

    #[serde(rename = "d", with = "utils::bytes")]
    data: Vec<u8>
}

impl OpaqueContact {
    pub(crate) fn new(id: Id, revision: i32, data: Vec<u8>) -> Self {
        Self { id, revision, data }
    }

    pub(crate) fn id(&self) -> &Id {
        &self.id
    }

    pub(crate) fn revision(&self) -> i32 {
        self.revision
    }

    /// Decrypts the envelope and validates the contact document inside it.
    pub(crate) fn decode(&self, identity: &CryptoIdentity) -> Result<(PhotonContact, Vec<u8>)> {
        if self.revision < 0 {
            return Err(Error::encoding(format!(
                "Contact revision is negative {}",
                self.revision
            )));
        }

        // 1. Decrypt: the envelope that was sealed for ourselves.
        let encoded = identity
            .decrypt(identity.id(), &self.data)
            .map_err(|error| Error::authentication(format!("Decrypting contact failed: {error}")))?;

        // 2. Decode: the CBOR bytes back into a document.
        let Value::Map(mut decoded) = serde_cbor::from_slice::<Value>(&encoded)
            .map_err(|error| Error::encoding(format!("Malformed contact data: {error}")))?
        else {
            return Err(Error::encoding("Contact data is not a map"));
        };
        // Older envelopes may omit the revision in the payload; the envelope
        // revision is authoritative for the resulting public contact.
        decoded
            .entry(Value::Text("v".into()))
            .or_insert(Value::Integer(self.revision.into()));

        let mut contact: PhotonContact = serde_cbor::value::from_value(Value::Map(decoded))
            .map_err(|error| Error::encoding(format!("Malformed contact data: {error}")))?;

        if contact.id != self.id {
            return Err(Error::encoding("Contact ID mismatch"));
        }
        contact.set_revision(self.revision);

        Ok((contact, encoded))
    }
}

impl Eq for OpaqueContact {}
impl PartialEq for OpaqueContact {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id &&
        self.revision == other.revision &&
        self.data == other.data
    }
}

impl hash::Hash for OpaqueContact {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.id.hash(state);
        self.revision.hash(state);
        self.data.hash(state);
    }
}

impl fmt::Display for OpaqueContact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f,
            "OpaqueContact={{ id: {}, revision: {}, data: {:?} }}",
            self.id,
            self.revision,
            self.data
        )
    }
}
