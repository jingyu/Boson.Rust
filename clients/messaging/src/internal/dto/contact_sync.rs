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

use serde::{Serialize, Deserialize};
use serde_repr::{Serialize_repr, Deserialize_repr};

use crate::{Error, Result};
use super::{
    ContactMutation,
    OpaqueContact,
};

#[derive(Serialize_repr, Deserialize_repr)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub(crate) enum SyncType {
    UpToDate = 0,
    Delta = 1,
    Snapshot = 2,
}

impl TryFrom<i32> for SyncType {
    type Error = Error;

    fn try_from(value: i32) -> Result<Self> {
        match value {
            0 => Ok(Self::UpToDate),
            1 => Ok(Self::Delta),
            2 => Ok(Self::Snapshot),
            _ => Err(Error::invalid_input(format!(
                "Invalid contact sync: {value}"
            ))),
        }
    }
}

/// A validated contact sync notification or response.
#[derive(Debug, Serialize, Deserialize)]
#[serde(try_from = "ContactSyncRaw")]
pub(crate) struct ContactSync {
    #[serde(rename = "v")]
    revision: i32,
    #[serde(rename = "t")]
    kind: SyncType,
    #[serde(rename = "d", skip_serializing_if = "Vec::is_empty")]
    mutations: Vec<ContactMutation>,
    #[serde(rename = "s", skip_serializing_if = "Vec::is_empty")]
    contacts: Vec<OpaqueContact>,
}

impl ContactSync {
    fn new(
        revision: i32,
        kind: SyncType,
        mutations: Vec<ContactMutation>,
        contacts: Vec<OpaqueContact>,
    ) -> Result<Self> {
        if !mutations.is_empty() && !contacts.is_empty() {
            return Err(Error::invalid_input(
                "Mutations and contacts can not be both present",
            ));
        }

        match kind {
            SyncType::UpToDate if !mutations.is_empty() || !contacts.is_empty() => {
                return Err(Error::invalid_input(
                    "Up-to-date sync does not require mutations or contacts",
                ));
            }
            SyncType::Delta if mutations.is_empty() || !contacts.is_empty() => {
                return Err(Error::invalid_input(
                    "Delta sync requires mutations and no contacts",
                ));
            }
            SyncType::Snapshot if !mutations.is_empty() => {
                return Err(Error::invalid_input(
                    "Snapshot sync does not require mutations",
                ));
            }
            _ => {}
        }

        Ok(Self {
            revision,
            kind,
            mutations,
            contacts,
        })
    }

    #[cfg(test)]
    pub(crate) fn up_to_date(revision: i32) -> Result<Self> {
        Self::new(revision, SyncType::UpToDate, Vec::new(), Vec::new())
    }

    #[cfg(test)]
    pub(crate) fn delta(revision: i32, mutations: Vec<ContactMutation>) -> Result<Self> {
        Self::new(revision, SyncType::Delta, mutations, Vec::new())
    }

    #[cfg(test)]
    pub(crate) fn snapshot(revision: i32, contacts: Vec<OpaqueContact>) -> Result<Self> {
        Self::new(revision, SyncType::Snapshot, Vec::new(), contacts)
    }

    pub(crate) fn kind(&self) -> SyncType {
        self.kind
    }

    pub(crate) fn revision(&self) -> i32 {
        self.revision
    }

    pub(crate) fn mutations(&self) -> &[ContactMutation] {
        &self.mutations
    }

    pub(crate) fn contacts(&self) -> &[OpaqueContact] {
        &self.contacts
    }
}


#[derive(Deserialize)]
struct ContactSyncRaw {
    #[serde(rename = "v")]
    revision: i32,

    #[serde(rename = "t")]
    kind: SyncType,

    #[serde(
        rename = "d",
        default,
        skip_serializing_if = "utils::is_default"
    )]
    mutations: Option<Vec<ContactMutation>>,

    #[serde(
        rename = "s",
        default,
        skip_serializing_if = "utils::is_default"
    )]
    contacts: Option<Vec<OpaqueContact>>,
}

impl TryFrom<ContactSyncRaw> for ContactSync {
    type Error = Error;

    fn try_from(data: ContactSyncRaw) -> Result<Self> {
        Self::new(
            data.revision,
            data.kind,
            data.mutations.unwrap_or_default(),
            data.contacts.unwrap_or_default(),
        )
    }
}
