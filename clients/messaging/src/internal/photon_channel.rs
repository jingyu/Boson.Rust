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
    sync::Arc,
    any::Any,
    time::SystemTime,
    collections::HashMap,
};
use serde::{Serialize, Deserialize};

use boson_api::{
    utils,
    Id,
    Identity,
};
use crate::{
    channel::{Channel, Permission},
    contact::ContactType,
    internal::OpaqueContact,
    ChannelMember,
    Error,
    Result,
};
use crate::{
    ContactHandler,
    ContactEditorHandler,
    ChannelMemberHandler,
    ChannelHandler,
    ChannelEditorHandler
};
use super::{
    PhotonContact,
    PhotonChannelMember,
    ChannelInfo,
    ChannelInfoUpdate,
};

/// Channel implementation backed by a local contact and its membership list.
#[derive(Clone, Serialize, Deserialize)]
pub struct PhotonChannel {
    #[serde(rename = "o", with = "utils::id")]
    owner: Id,

    #[serde(rename = "p")]
    permission: i32,

    #[serde(
        rename = "nt",
        default,
        skip_serializing_if = "utils::is_default"
    )]
    notice: Option<String>,

    #[serde(
        rename = "a",
        default,
        skip_serializing_if = "utils::is_default"
    )]
    announce: bool,


    #[serde(flatten)]
    contact: PhotonContact,

    #[serde(skip)]
    members: HashMap<Id, PhotonChannelMember>,
    #[serde(skip)]
    _members_loader: Option<Arc<dyn Fn() -> Vec<PhotonChannelMember> + Send + Sync>> ,
    #[serde(skip)]
    members_epoch: u64,
}

impl PhotonChannel {
    pub(crate) fn photon_contact(&self) -> PhotonContact {
        self.contact.clone()
    }

    pub(crate) fn photon_members(&self) -> Vec<PhotonChannelMember> {
        self.members.values().cloned().collect()
    }

    pub(crate) fn new(
        contact: PhotonContact,
        owner: Id,
        permission: Permission,
        notice: Option<String>,
        announce: bool,
    ) -> Self {
        Self {
            owner,
            permission: permission as i32,
            notice,
            announce,
            contact,
            members: HashMap::new(),
            _members_loader: None,
            members_epoch: 0,
        }
    }

    pub(crate) fn contact(&self) -> &PhotonContact {
        &self.contact
    }

    pub(crate) fn set_revision(&mut self, revision: i32) {
        self.contact.revision = revision;
    }

    pub(crate) fn has_session_key(&self) -> bool {
        self.contact.session_key().is_some()
    }

    pub(crate) fn session_key(&self) -> &[u8] {
        self.contact
            .session_key()
            .expect("INTERNAL ERROR: channel sessionKey not set")
    }

    pub(crate) fn try_load_members(&mut self) -> Result<()> {
        // TODO:
        // Try loading members by using loader, which is trying load channel members from database.
        Ok(())
    }

    pub(crate) fn set_channel_members(&mut self, members: Vec<PhotonChannelMember>) -> Result<()> {
        let mut members_map = HashMap::new();
        for member in members {
            members_map.insert(*member.id(), member);
        }

        if !members_map.contains_key(&self.owner) {
            return Err(Error::invalid_state("Owner is not present in the members list"));
        }

        self.members = members_map;
        Ok(())
    }

    pub(crate) fn remove_members(&mut self, ids: &[Id]) -> Vec<ChannelMember> {
        let mut removed = Vec::new();
        for id in ids {
            if let Some(member) = self.members.remove(id) {
                removed.push(Box::new(member) as ChannelMember);
            }
        }
        removed
    }

    pub(crate) fn invalidate_members(&mut self) {
        self.members.clear();
        self.members_epoch += 1;
    }

    pub(crate) fn to_opaque(
        &self,
        identity: &boson_api::CryptoIdentity
    ) -> Result<OpaqueContact> {
        let encoded = self.serialize();
        let encrypted = identity.encrypt(identity.id(), &encoded)?;
        Ok(OpaqueContact::new(
            self.contact.id,
            self.contact.revision,
            encrypted,
        ))
    }

    fn serialize(&self) -> Vec<u8> {
        serde_cbor::to_vec(self).expect("Serializing PhotonChannel error")
    }

    pub(crate) fn edit_channel(&self) -> PhotonChannelEditor {
        PhotonChannelEditor::new(self.clone())
    }
}

impl Eq for PhotonChannel {}
impl PartialEq for PhotonChannel {
    fn eq(&self, other: &Self) -> bool {
        self.owner == other.owner &&
        self.permission == other.permission &&
        self.notice == other.notice &&
        self.announce == other.announce &&
        self.members == other.members &&
        self.contact == other.contact
    }
}

impl AsRef<dyn ChannelHandler> for PhotonChannel {
    fn as_ref(&self) -> &(dyn ChannelHandler + 'static) {
        self
    }
}

impl Into<Channel> for PhotonChannel {
    fn into(self) -> Channel {
        Box::new(self)
    }
}

impl From<Channel> for PhotonChannel {
    fn from(value: Channel) -> Self {
        let value: Box<dyn Any> = value;
        *value
            .downcast::<Self>()
            .expect("not a PhotonChannel object")
    }
}

impl From<&Channel> for PhotonChannel {
    fn from(value: &Channel) -> Self {
        let value: &dyn Any = &**value;
        value.downcast_ref::<Self>()
            .expect("not a PhotonChannel object")
            .clone()
    }
}

impl From<&ChannelInfo> for PhotonChannel {
    fn from(info: &ChannelInfo) -> Self {
        let mut members = HashMap::new();
        for member in info.members() {
            members.insert(*member.id(), member.clone());
        }
        Self {
            contact     : PhotonContact::from(info),
            owner       : *info.owner_id(),
            permission  : info.permission() as i32,
            notice      : info.notice().map(ToString::to_string),
            announce    : info.announce(),
            members,
            _members_loader: None,
            members_epoch: 0,
        }
    }
}

impl ContactHandler for PhotonChannel {
    fn id(&self) -> &Id {
        self.contact.id()
    }

    fn contact_type(&self) -> ContactType {
        self.contact.contact_type()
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
        Box::new(PhotonChannelEditor::new(self.clone())) as Box<dyn ContactEditorHandler>
    }
}

impl ChannelHandler for PhotonChannel {
    fn owner(&self) -> &Id {
        &self.owner
    }

    fn permission(&self) -> Permission {
        Permission::from_i32(self.permission)
    }

    fn notice(&self) -> Option<&str> {
        self.notice.as_deref()
    }

    fn is_announced(&self) -> bool {
        self.announce
    }

    fn size(&self) -> usize {
        self.members.len()
    }

    fn banned(&self) -> usize {
        self.members.values().filter(|member|
            member.role() == crate::channel::Role::Banned
        ).count()
    }

    fn members(&self) -> Vec<Box<dyn ChannelMemberHandler>> {
        self.members.values().cloned().map(|m|
            Box::new(m) as Box<dyn ChannelMemberHandler>
        ).collect()
    }

    fn member(&self, member_id: &Id) -> Option<Box<dyn ChannelMemberHandler>> {
        self.members
            .get(member_id)
            .cloned()
            .map(|m| Box::new(m) as Box<dyn ChannelMemberHandler>)
    }

    fn edit(&self) -> Box<dyn ChannelEditorHandler> {
        Box::new(PhotonChannelEditor::new(self.clone())) as Box<dyn ChannelEditorHandler>
    }
}

pub struct PhotonChannelEditor {
    origin: PhotonChannel,
    owner: Id,
    permission: i32,
    name: Option<String>,
    notice: Option<String>,
    announce: bool,
    remark: Option<String>,
    tags: Option<String>,
    muted: bool,
    blocked: bool,
    updated_at: i64,
    revision: i32,
    modified: bool,
}

impl PhotonChannelEditor {
    pub(crate) fn new(channel: PhotonChannel) -> Self {
        Self {
            owner: channel.owner,
            permission: channel.permission,
            name: channel.contact.name.clone(),
            notice: channel.notice.clone(),
            announce: channel.announce,
            remark: channel.contact.remark.clone(),
            tags: channel.contact.tags.clone(),
            muted: channel.contact.muted,
            blocked: channel.contact.blocked,
            updated_at: channel.contact.updated_at,
            revision: channel.contact.revision,
            origin: channel,
            modified: false,
        }
    }

    fn mark_modified(&mut self) {
        self.modified = true;
        self.updated_at = boson_api::as_ms!(SystemTime::now()) as i64;
    }

    pub(crate) fn set_owner(mut self, owner: Id) -> Self {
        if self.owner != owner {
            self.owner = owner;
            self.mark_modified();
        }
        self
    }

    pub(crate) fn set_permission(mut self, permission: Permission) -> Self {
        if self.permission != permission as i32 {
            self.permission = permission as i32;
            self.mark_modified();
        }
        self
    }

    pub(crate) fn _set_name(mut self, name: String) -> Self {
        if self.name.as_deref() != Some(name.as_str()) {
            self.name = Some(name);
            self.mark_modified();
        }
        self
    }

    pub(crate) fn set_name_option(mut self, name: Option<String>) -> Self {
        if self.name != name {
            self.name = name;
            self.mark_modified();
        }
        self
    }

    pub(crate) fn set_notice(mut self, notice: Option<String>) -> Self {
        if self.notice != notice {
            self.notice = notice;
            self.mark_modified();
        }
        self
    }

    pub(crate) fn set_announce(mut self, announce: bool) -> Self {
        if self.announce != announce {
            self.announce = announce;
            self.mark_modified();
        }
        self
    }

    pub(crate) fn set_session_key(mut self, session_key: Option<Vec<u8>>) -> Self {
        if self.origin.contact.session_key != session_key {
            self.origin.contact.session_key = session_key;
            self.mark_modified();
        }
        self
    }

    pub(crate) fn _set_revision(mut self, revision: i32) -> Self {
        if self.revision != revision {
            self.revision = revision;
            self.mark_modified();
        }
        self
    }

    pub(crate) fn _set_updated_at(mut self, updated_at: i64) -> Self {
        if self.updated_at != updated_at {
            self.updated_at = updated_at;
            self.modified = true;
        }
        self
    }

    pub(crate) fn patch(mut self, changes: &ChannelInfoUpdate) -> Self {
        if let Some(permission) = changes.permission() {
            self = self.set_permission(permission);
        }
        if let Some(name) = changes.name() {
            self = self.set_name_option(name.map(ToString::to_string));
        }
        if let Some(notice) = changes.notice() {
            self = self.set_notice(notice.map(ToString::to_string));
        }
        if let Some(announce) = changes.announce() {
            self = self.set_announce(announce);
        }
        self
    }

    fn build_inner(mut self) -> PhotonChannel {
        if !self.modified {
            return self.origin;
        }
        self.origin.owner = self.owner;
        self.origin.permission = self.permission;
        self.origin.notice = self.notice;
        self.origin.announce = self.announce;
        self.origin.contact.name = self.name;
        self.origin.contact.remark = self.remark;
        self.origin.contact.tags = self.tags;
        self.origin.contact.muted = self.muted;
        self.origin.contact.blocked = self.blocked;
        self.origin.contact.updated_at = self.updated_at;
        self.origin.contact.revision = self.revision;
        self.origin
    }

    pub(crate) fn build(self) -> PhotonChannel {
        self.build_inner()
    }
}

impl ChannelEditorHandler for PhotonChannelEditor {
    fn set_permission(&mut self, permission: Permission) {
        if self.permission != permission as i32 {
            self.permission = permission as i32;
            self.mark_modified();
        }
    }

    fn set_name(&mut self, name: String) {
        if self.name.as_deref() != Some(name.as_str()) {
            self.name = Some(name);
            self.mark_modified();
        }
    }

    fn set_notice(&mut self, notice: Option<String>) {
        if self.notice != notice {
            self.notice = notice;
            self.mark_modified();
        }
    }

    fn set_announce(&mut self, announce: bool) {
        if self.announce != announce {
            self.announce = announce;
            self.mark_modified();
        }
    }

    fn build(self: Box<Self>) -> Box<dyn ChannelHandler> {
        Box::new((*self).build_inner()) as Box<dyn ChannelHandler>
    }
}

impl ContactEditorHandler for PhotonChannelEditor {
    fn set_remark(&mut self, remark: String) {
        if self.remark.as_deref() != Some(remark.as_str()) {
            self.remark = Some(remark);
            self.mark_modified();
        }
    }

    fn set_tags(&mut self, tags: String) {
        if self.tags.as_deref() != Some(tags.as_str()) {
            self.tags = Some(tags);
            self.mark_modified();
        }
    }

    fn set_muted(&mut self, muted: bool) {
        if self.muted != muted {
            self.muted = muted;
            self.mark_modified();
        }
    }

    fn set_blocked(&mut self, blocked: bool) {
        if self.blocked != blocked {
            self.blocked = blocked;
            self.mark_modified();
        }
    }

    fn build(self: Box<Self>) -> Box<dyn ContactHandler> {
        Box::new((*self).build_inner()) as Box<dyn ContactHandler>
    }
}

