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
    any::Any,
    time::SystemTime
};
use base64::Engine as _;
use serde::{Serialize, Deserialize};

use boson_api::{
    utils,
    Id,
    Identity,
};
use crate::{
    contact::{Contact, ContactType},
    ContactEditorHandler,
    ContactHandler,
    Result,
};
use super::{
    ChannelInfo,
    OpaqueContact
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ChannelMetadata {
    pub(crate) id: Id,
    pub(crate) owner: Id,
    pub(crate) permission: i32,
    pub(crate) notice: Option<String>,
    pub(crate) announce: bool,
}

#[derive(Debug, Clone, Eq, Serialize, Deserialize)]
pub struct PhotonContact {
     #[serde(rename = "id", with = "utils::id")]
    pub(crate) id: Id,

    #[serde(rename = "t")]
    pub(crate) contact_type: i32,

    #[serde(
        rename = "sk",
        default, with = "utils::bytes_opt"
    )]
    pub(crate) session_key: Option<Vec<u8>>,

    #[serde(
        rename = "n",
        default,
        skip_serializing_if = "utils::is_default"
    )]
    pub(crate) name: Option<String>,

    #[serde(
        rename = "r",
        default,
        skip_serializing_if = "utils::is_default"
    )]
    pub(crate) remark: Option<String>,

    #[serde(
        rename = "ts",
        default,
        skip_serializing_if = "utils::is_default"
    )]
    pub(crate) tags: Option<String>,

    #[serde(
        rename = "m",
        default,
        skip_serializing_if = "utils::is_default"
    )]
    pub(crate) muted: bool,

    #[serde(
        rename = "b",
        default,
        skip_serializing_if = "utils::is_default"
    )]
    pub(crate) blocked: bool,

    #[serde(rename = "c")]
    pub(crate) created_at: i64,

    #[serde(rename = "u")]
    pub(crate) updated_at: i64,

    #[serde(rename = "v")]
    pub(crate) revision: i32,

    #[serde(skip)]
    pub(crate) channel: Option<ChannelMetadata>,
}

impl PhotonContact {
    pub(crate) fn new(id: Id, contact_type: ContactType, created_at: i64) -> Self {
        Self {
            id,
            contact_type: contact_type as i32,
            session_key: None,
            created_at,
            updated_at: created_at,

            name: None,
            remark: None,
            tags: None,
            muted: false,
            blocked: false,
            revision: 0,
            channel: None,
        }
    }

    pub(crate) fn session_key(&self) -> Option<&[u8]> {
        self.session_key.as_deref()
    }

    pub(crate) fn set_session_key(&mut self, session_key: Option<Vec<u8>>) {
        self.session_key = session_key;
    }

    pub(crate) fn set_name(&mut self, name: Option<String>) {
        self.name = name;
    }

    pub(crate) fn set_revision(&mut self, revision: i32) {
        self.revision = revision;
    }

    pub(crate) fn set_updated_at(&mut self, updated_at: i64) {
        self.updated_at = updated_at;
    }

    pub fn is(&self, other: &Self) -> bool {
        self.id == other.id
    }

    #[allow(unused)]
    pub(crate) fn created_i64(&self) -> i64 {
        self.created_at
    }

    pub(crate) fn updated_i64(&self) -> i64 {
        self.updated_at
    }

    pub(crate) fn edit_contact(&self) -> PhotonContactEditor {
        PhotonContactEditor::new(self.clone())
    }

    pub(crate) fn to_opaque(&self, identity: &boson_api::CryptoIdentity) -> Result<OpaqueContact> {
        let encoded = self.serialize();
        let encrypted = identity
            .encrypt(identity.id(), &encoded)
            .unwrap();

        Ok(OpaqueContact::new(
            self.id,
            self.revision,
            encrypted
        ))
    }

    pub(crate) fn serialize(&self) -> Vec<u8> {
        serde_cbor::to_vec(self).expect("Serializing PhotonContact failed")
    }
}

impl PartialEq for PhotonContact {
    fn eq(&self, other: &Self) -> bool {
        self.is(other)
    }
}

impl ContactHandler for PhotonContact {
    fn id(&self) -> &Id {
        &self.id
    }

    fn contact_type(&self) -> ContactType {
        ContactType::from_i32(self.contact_type)
    }

    fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    fn remark(&self) -> Option<&str> {
        self.remark.as_deref()
    }

    fn tags(&self) -> Option<&str> {
        self.tags.as_deref()
    }

    fn is_muted(&self) -> bool {
        self.muted
    }

    fn is_blocked(&self) -> bool {
        self.blocked
    }

    fn created(&self) -> SystemTime {
        boson_api::from_ms!(self.created_at as u64)
    }

    fn updated(&self) -> SystemTime {
        boson_api::from_ms!(self.updated_at as u64)
    }

    fn revision(&self) -> i32 {
        self.revision
    }

    fn edit(&self) -> Box<dyn ContactEditorHandler> {
        PhotonContactEditor::new(self.clone()).into()
    }
}
impl Into<Contact> for PhotonContact {
    fn into(self) -> Contact {
        Box::new(self)
    }
}

impl From<Contact> for PhotonContact {
    fn from(value: Contact) -> Self {
        let value: Box<dyn Any> = value;
            *value
                .downcast::<Self>()
                .expect("not a PhotonContact object")
    }
}

impl From<&ChannelInfo> for PhotonContact {
    fn from(ci: &ChannelInfo) -> Self {
        Self {
            id: *ci.channel_id(),
            contact_type: ContactType::Channel as i32,
            session_key: ci.session_key().map(ToOwned::to_owned),
            name: ci.name().map(ToString::to_string),
            remark: None,
            tags: None,
            muted: false,
            blocked: false,
            created_at: ci.created_at(),
            updated_at: ci.updated_at(),
            revision: 0,
            channel: None,
        }
    }
}

pub(crate) struct PhotonContactEditor {
    session_key: Option<Vec<u8>>,
    name: Option<String>,
    remark: Option<String>,
    tags: Option<String>,
    muted: bool,
    blocked: bool,
    updated_at: i64,
    revision: i32,

    contact: PhotonContact,
    modified: bool,
}

impl PhotonContactEditor {
    pub(crate) fn new(contact: PhotonContact) -> Self {
        Self {
            session_key: contact.session_key.clone(),
            name: contact.name.clone(),
            remark: contact.remark.clone(),
            tags: contact.tags.clone(),
            muted: contact.muted,
            blocked: contact.blocked,
            updated_at: contact.updated_at,
            revision: contact.revision,
            contact,
            modified: false,
        }
    }

    pub(crate) fn set_session_key(&mut self, session_key: Option<Vec<u8>>) -> &mut Self {
        if self.session_key != session_key {
            self.session_key = session_key;
            self.modified = true;
            self.updated_at = boson_api::as_ms!(SystemTime::now()) as i64;
        }
        self
    }

    pub(crate) fn set_name(&mut self, name: String) -> &mut Self {
        if self.name.as_deref() != Some(name.as_str()) {
            self.name = Some(name);
            self.modified = true;
            self.updated_at = boson_api::as_ms!(SystemTime::now()) as i64;
        }
        self
    }

    pub(crate) fn set_updated_at(&mut self, updated_at: i64) -> &mut Self {
        if self.updated_at != updated_at {
            self.updated_at = updated_at;
            self.modified = true;
        }
        self
    }

    pub(crate) fn set_revision(&mut self, revision: i32) -> &mut Self {
        if self.revision != revision {
            self.revision = revision;
            self.modified = true;
        }
        self
    }

    #[allow(unused)]
    pub(crate) fn patch(&mut self, changes: &serde_json::Value) -> &mut Self {
        let Some(fields) = changes.as_object() else {
            return self;
        };
        for (field, value) in fields {
            match field.as_str() {
                "t" | "id" => {}
                "sk" => {
                    let bytes = match value {
                        serde_json::Value::Array(items) => items
                            .iter()
                            .map(|item| item.as_u64().and_then(|v| u8::try_from(v).ok()))
                            .collect::<Option<Vec<_>>>(),
                        serde_json::Value::String(text) => {
                            base64::engine::general_purpose::STANDARD.decode(text).ok()
                        }
                        _ => None,
                    };
                    if let Some(bytes) = bytes {
                        self.set_session_key(Some(bytes));
                    }
                }
                "n" => {
                    if let Some(name) = value.as_str() {
                        self.set_name(name.to_string());
                    }
                }
                "r" => {
                    if let Some(remark) = value.as_str() {
                        self.set_remark(remark.to_string());
                    }
                }
                "ts" => {
                    if let Some(tags) = value.as_str() {
                        self.set_tags(tags.to_string());
                    }
                }
                "m" => {
                    if let Some(muted) = value.as_bool() {
                        self.set_muted(muted);
                    }
                }
                "b" => {
                    if let Some(blocked) = value.as_bool() {
                        self.set_blocked(blocked);
                    }
                }
                "u" => {
                    if let Some(updated_at) = value.as_i64() {
                        self.set_updated_at(updated_at);
                    }
                }
                "v" => {
                    if let Some(revision) = value.as_i64() {
                        self.set_revision(revision as i32);
                    }
                }
                _ => {}
            }
        }
        self
    }

    pub(crate) fn build(self) -> PhotonContact {
        if !self.modified {
            return self.contact;
        }

        let mut contact = self.contact;
        contact.session_key = self.session_key;
        contact.name = self.name;
        contact.remark = self.remark;
        contact.tags = self.tags;
        contact.muted = self.muted;
        contact.blocked = self.blocked;
        contact.updated_at = self.updated_at;
        contact.revision = self.revision;
        contact
    }
}

impl ContactEditorHandler for PhotonContactEditor {
    fn set_remark(&mut self, remark: String) {
        if self.remark.as_deref() != Some(remark.as_str()) {
            self.remark = Some(remark);
            self.modified = true;
            self.updated_at = boson_api::as_ms!(SystemTime::now()) as i64;
        }
    }

    fn set_tags(&mut self, tags: String) {
        if self.tags.as_deref() != Some(tags.as_str()) {
            self.tags = Some(tags);
            self.modified = true;
            self.updated_at = boson_api::as_ms!(SystemTime::now()) as i64;
        }
    }

    fn set_muted(&mut self, muted: bool) {
        if self.muted != muted {
            self.muted = muted;
            self.modified = true;
            self.updated_at = boson_api::as_ms!(SystemTime::now()) as i64;
        }
    }

    fn set_blocked(&mut self, blocked: bool) {
        if self.blocked != blocked {
            self.blocked = blocked;
            self.modified = true;
            self.updated_at = boson_api::as_ms!(SystemTime::now()) as i64;
        }
    }

    fn build(self: Box<Self>) -> Box<dyn ContactHandler> {
        let this = *self;
        if !this.modified {
            return Box::new(this.contact) as Box<dyn ContactHandler>;
        }

        let mut contact = this.contact;
        contact.session_key = this.session_key;
        contact.name = this.name;
        contact.remark = this.remark;
        contact.tags = this.tags;
        contact.muted = this.muted;
        contact.blocked = this.blocked;
        contact.updated_at = this.updated_at;
        contact.revision = this.revision;
        Box::new(contact) as Box<dyn ContactHandler>
    }
}

impl Into<Box<dyn ContactEditorHandler>> for PhotonContactEditor {
    fn into(self) -> Box<dyn ContactEditorHandler> {
        Box::new(self)
    }
}

#[cfg(test)]
#[path = "../unitests/test_contact.rs"]
mod test_contact;
