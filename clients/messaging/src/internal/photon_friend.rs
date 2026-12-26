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
    cell::RefCell,
    fmt,
    hash::{Hash, Hasher},
    rc::Rc,
    time::SystemTime,
};

use boson_api::{
    CryptoContext,
    Id,
};
use crate::{
    ContactType,
    ContactHandler,
    ContactEditorHandler,
    Result,
};
use crate::internal::{
    OpaqueContact,
    PhotonContact,
};

#[derive(Debug, Clone, Eq)]
pub(crate) struct PhotonFriend {
    contact: PhotonContact,
}

impl PhotonFriend {
    pub(crate) fn create(
        id: Id,
        session_key: Vec<u8>,
        remark: Option<String>,
    ) -> Self {
        let created_at = boson_api::as_ms!(SystemTime::now()) as i64;
        Self::from(PhotonContact {
            id,
            contact_type: ContactType::Friend as i32,
            session_key: Some(session_key),
            name: None,
            remark,
            tags: None,
            muted: false,
            blocked: false,
            created_at,
            updated_at: created_at,
            revision: 0,
            channel: None,
        })
    }

    pub(crate) fn contact(&self) -> &PhotonContact {
        &self.contact
    }

    pub(crate) fn set_revision(&mut self, revision: i32) {
        self.contact.revision = revision;
    }

    pub(crate) fn to_opaque(
        &self,
        context: Rc<RefCell<CryptoContext>>
    ) -> Result<OpaqueContact> {
        let encoded = self.contact.serialize();
        let encrypted = context
            .borrow_mut()
            .encrypt(encoded.as_slice())
            .unwrap();

        Ok(OpaqueContact::new(
            self.contact.id().clone(),
            self.contact.revision(),
            encrypted
        ))
    }
}

impl ContactHandler for PhotonFriend {
    fn id(&self) -> &Id {
        self.contact.id()
    }

    fn contact_type(&self) -> ContactType {
        ContactType::Friend
    }

    fn name(&self) -> Option<&str> {
        self.contact.name()
    }

    fn remark(&self) -> Option<&str> {
        self.contact.remark()
    }

    fn tags(&self) -> Option<&str> {
        self.contact.tags()
    }

    fn is_muted(&self) -> bool {
        self.contact.is_muted()
    }

    fn is_blocked(&self) -> bool {
        self.contact.is_blocked()
    }

    fn created(&self) -> SystemTime {
        self.contact.created()
    }

    fn updated(&self) -> SystemTime {
        self.contact.updated()
    }

    fn revision(&self) -> i32 {
        self.contact.revision()
    }

    fn edit(&self) -> Box<dyn ContactEditorHandler> {
        self.contact.edit()
    }
}

impl PartialEq for PhotonFriend {
    fn eq(&self, other: &Self) -> bool {
        self.contact.id() == other.contact.id()
    }
}

impl Hash for PhotonFriend {
    fn hash<H: Hasher>(&self, state: &mut H) {
        0x6030_AF91.hash(state);
        self.contact.id().hash(state);
    }
}

impl From<PhotonContact> for PhotonFriend {
    fn from(contact: PhotonContact) -> Self {
        Self { contact }
    }
}

impl fmt::Display for PhotonFriend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Friend: {}", self.contact.id)?;

        if let Some(name) = &self.contact.name() {
            write!(f, ", name={name}")?;
        }
        if let Some(remark) = &self.contact.remark() {
            write!(f, ", remark={remark}")?;
        }
        if let Some(tags) = &self.contact.tags() {
            write!(f, ", tags={tags}")?;
        }

        if self.contact.is_muted() {
            write!(f, ", muted")?;
        }
        if self.contact.is_blocked() {
            write!(f, ", blocked")?;
        }

        write!(
            f,
            ", createdAt={:?} updatedAt={:?} revision={}]",
            self.contact.created(),
            self.contact.updated(),
            self.contact.revision(),
        )
    }
}
