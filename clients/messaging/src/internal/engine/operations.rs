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

use std::time::SystemTime;
use serde_cbor::Value;
use log::{warn, info, debug, error};
use super::mqtt;

pub(crate) use boson_api::{
    Id,
    Identity,
    signature,
};
use crate::{
    ChannelHandler,
    channel::{Permission, Role},
    contact::{Contact, ContactType, ContactHandler},
    Error,
    message::MessageType,
    Result,
    session_info::SessionInfo,
    FriendRequestHandler,
    InviteTicket,
    Message,
    MessageHandler,
    MessageOriginated,
    ContactEditorHandler,
};
use crate::internal::{
    ChannelSessionKeyRotation,
    ContactMutation,
    ChannelInfoUpdate,
    PhotonFriendRequest,
    NewChannelInfo,
    PhotonChannel,
    PhotonContact,
    PhotonContent,
    PhotonMessage,
    PhotonConversation,
    PhotonFriend,
    handshake::Handshake,
};
use crate::internal::rpc::{
    response,
    request::RPCRequest,
};
use super::ClientEngine;

impl ClientEngine {
    pub(crate) async fn get_conversation(
        &self,
        id: &Id,
    ) -> Result<Option<PhotonConversation>> {
        Ok(self.repository
            .borrow_mut()
            .load_conversation(id)
            .map_err(|e| Error::database(e.to_string()))?
            .map(|v| v.borrow().snapshot())
        )
    }

    pub(crate) async fn get_conversation_list(
        &self,
    ) -> Result<Vec<PhotonConversation>> {
        Ok(self.repository
            .borrow_mut()
            .load_conversations()
            .map_err(|e| Error::database(e.to_string()))?
            .into_iter()
            .map(|v| v.borrow().snapshot())
            .collect::<Vec<_>>()
        )
    }

    pub(crate) async fn remove_conversation(&self, id: &Id) -> Result<()> {
        self.repository
            .borrow_mut()
            .remove_conversation(id)
            .map(|_| ())
    }

    pub(crate) async fn remove_conversation_list(&self, ids: &[Id]) -> Result<()> {
        for id in ids {
            _ = self.repository
                .borrow_mut()
                .remove_conversation(&id)
                .map_err(|e| error!("Failed to remove conversation {}: {}", id, e));
        }
        Ok(())
    }

    pub(crate) async fn get_messages_until(
        &self,
        conversation_id: Id,
        until: Option<i64>,
        limit: i32,
        offset: usize,
    ) -> Result<Vec<PhotonMessage>> {
        if limit <= 0 {
            return Err(Error::invalid_input("limit must be greater than 0"));
        }
        self.repository
            .borrow_mut()
            .messages_before(
                &conversation_id,
                until.unwrap_or(i64::MAX),
                limit as usize,
                offset,
            )
    }

    pub(crate) async fn get_messages_in_range(
        &self,
        conversation_id: Id,
        begin: i64,
        end: i64,
    ) -> Result<Vec<PhotonMessage>> {
        if begin > end {
            return Err(Error::invalid_input(
                "begin must be less than or equal to end"));
        }
        self.repository
            .borrow_mut()
            .messages_in_range(&conversation_id, begin, end)
    }

    pub(crate) async fn _remove_message(&self, message_id: i64) -> Result<()> {
        self.repository
            .borrow_mut()
            .remove_message(message_id)
            .map(|_| ())
    }

    pub(crate) async fn remove_messages(&self, message_ids: &[i64]) -> Result<()> {
        self.repository
            .borrow_mut()
            .remove_messages(message_ids)
            .map(|_| ())
    }

    pub(crate) async fn remove_messages_by_conversation(
        &self,
        conversation_id: &Id,
    ) -> Result<()> {
        self.repository
            .borrow_mut()
            .remove_conversation(conversation_id)
            .map(|_| ())
    }

    pub(crate) async fn get_sessions(&self) -> Result<Vec<SessionInfo>> {
        let request = RPCRequest::list_sessions(0);
        match self.send_rpccall(
            self.peer_id(),
            request
        ).await? {
            response::Value::SessionList(sessions) => {
                debug!("Received session list with {} sessions", sessions.len());
                Ok(sessions)
            },
            _ => return Err(Error::encoding(
                "The response was not a session list.")),
        }
    }

    pub(crate) async fn revoke_session(&self, device_id: &Id) -> Result<()> {
        if device_id == self.device_id() {
            return Err(Error::invalid_input(
                "Cannot revoke the current session"));
        }

        debug!("Revoking session for device {device_id}");

        let request = RPCRequest::revoke_session(0, *device_id);
        match self.send_rpccall(
            self.peer_id(),
            request
        ).await? {
            response::Value::SessionRevoke(_) => {
                info!("Session successfully revoked for device {device_id}");
                Ok(())
            },
            _ => return Err(Error::encoding(
                "The response was not a session revoke response."))
        }
    }

    pub(crate) async fn send_friend_request(
        &self,
        user_id: &Id,
        hello: Option<String>
    ) -> Result<()> {
        if user_id == self.user_identity.id() {
            return Err(Error::invalid_input(
                "Cannot send a friend request to yourself"));
        }

        let timestamp = self.origin_timestamp();
        let handshake = Handshake::friend_request(hello.as_deref(), timestamp);
        let payload = handshake.serialize();
        let request = PhotonFriendRequest::new(
            *user_id,
            *self.user_identity.id(),
            hello.as_deref(),
            timestamp,
            None,
        );

        let message = PhotonMessage::bytes(
            PhotonMessage::message_id(self.device_id(), timestamp)?,
            *user_id,
            MessageType::Handshake,
            timestamp,
            Value::Bytes(payload),
        );

        info!(
            "Sending friend request to {user_id} with hello: {}",
            hello.as_deref().unwrap_or("N/A")
        );

        self.send_message_internal(message)
            .await
            .map_err(|e| {
                error!("Sending byte message failed: {e}");
                e
            })?;

        if let Err(e) = self.put_friend_request(&request) {
            warn!("Cache pending friend request failed: {e}");
            self.contact_sync_needed.set(true);
        }

        info!("Friend request successfully sent to {user_id}");
        Ok(())
    }

    pub(crate) async fn accept_friend_request(&self, user_id: &Id) -> Result<()> {
        let Some(mut request) = self.friend_request(user_id) else {
            return Err(Error::invalid_state(
                format!("No friend request found from {user_id}")));
        };
        if request.initiator_id() == self.user_id() {
            return Err(Error::invalid_state(
                "Can not accept the friend request from yourself"));
        }
        if request.is_accepted() {
            return Err(Error::invalid_state(
                "Friend request has already been accepted"));
        }
        if request.is_expired() {
            return Err(Error::invalid_state("Friend request has expired"));
        }
        if self.get_contact(user_id).await
            .is_some_and(|contact| {
                contact.is_blocked() ||
                contact.contact_type() == ContactType::Channel ||
                contact.contact_type() == ContactType::Friend
            })
        {
            return Err(Error::invalid_state(
                "Cannot accept a friend request from a blocked user, channel, or existing friend",
            ));
        }

        let session_key = signature::KeyPair::random();
        let session_sk = session_key.private_key().as_bytes().to_vec();
        let encrypted_sk = self.self_context
            .borrow_mut()
            .encrypt(&session_sk)
            .map_err(|e| Error::invalid_state(
                format!("Encrypting session key failed {e}")))?;

        let timestamp = self.origin_timestamp();
        let handshake = Handshake::friend_request_accept(session_sk, timestamp);
        let message = PhotonMessage::bytes(
            PhotonMessage::message_id(self.device_id(), timestamp)?,
            *user_id,
            MessageType::Handshake,
            timestamp,
            Value::Bytes(handshake.serialize()),
        );

        debug!("Sending friend request acceptance to {user_id}");

        self.send_message_internal(message)
            .await
            .map_err(|e| {error!("{e}");e})?;

        debug!("Friend request acceptance successfully sent to {user_id}");

        request.accept_now();

        if let Err(error) = self.put_friend_request(&request) {
            warn!("Failed to cache accepted friend request: {error}");
            self.contact_sync_needed.set(true);
        }
        debug!("Friend request accepted, adding to contacts");

        if let Err(error) = self
            .add_friend_internal(*user_id, encrypted_sk, None)
            .await
        {
            warn!("Failed to add accepted friend {user_id} locally: {error}");
            self.contact_sync_needed.set(true);
        }

        Ok(())
    }

    pub(crate) fn friend_request(&self, id: &Id) -> Option<PhotonFriendRequest> {
        self.repository
            .borrow_mut()
            .load_friend_request(id)
            .unwrap_or_default()
    }

    pub(crate) fn friend_requests(&self) -> Vec<PhotonFriendRequest> {
        self.repository
            .borrow_mut()
            .load_friend_requests()
            .unwrap_or_default()
    }

    pub(crate) fn remove_friend_request(&self, user_id: &Id) -> Result<()> {
        self.repository
            .borrow_mut()
            .remove_friend_request(user_id)
            .map(|_| ())
    }

    pub(crate) fn remove_friend_requests(&self, user_ids: &[Id]) -> Result<()> {
        for user_id in user_ids {
            self.remove_friend_request(user_id)?;
        }
        Ok(())
    }

    pub(crate) async fn add_friend(
        &self,
        user_id: Id,
        session_key: Vec<u8>,
        remark: Option<String>,
    ) -> Result<()> {
        if self.user_id() == &user_id {
            return Err(Error::invalid_input(
                "Cannot add yourself as a friend"));
        }

        debug!("Adding friend: {} with remark: {:?}", user_id, remark);

        let key = session_key.as_slice();
        let encrypted_sk = self.self_context
            .borrow_mut()
            .encrypt(key)
            .map_err(|error| {
                error!("Failed to encrypt session key for friend {}: {error}", user_id);
                Error::encoding(format!("Session key encryption failed: {error}"))
            })?;

        let _ = session_key;
        self.add_friend_internal(user_id, encrypted_sk, remark)
            .await
    }

    pub(super) async fn add_friend_internal(
        &self,
        id: Id,
        session_key: Vec<u8>, //encrypted session key
        remark: Option<String>
    ) -> Result<()> {
        let revision = self.contacts_revision.get();
        let contact = self.repository
            .borrow_mut()
            .load_contact(&id)
            .unwrap_or_default();

        if let Some(existing) = contact {
            if existing.contact_type() == ContactType::Auto {
                // A user known only as an AUTO contact becomes the friend in place,
                // keeping the existing remark/tags/muted/blocked state.

                let now = boson_api::as_ms!(SystemTime::now()) as i64;
                let remark = remark.or_else(|| existing.remark().map(ToString::to_string));
                let mut editor = existing.edit_contact();
                editor.set_session_key(Some(session_key));
                if let Some(remark) = remark {
                    editor.set_remark(remark);
                }
                editor.set_updated_at(now.max(existing.updated_i64()));
                editor.set_revision(revision);
                let friend = PhotonFriend::from(editor.build());

                let mutation = ContactMutation::update(
                    revision,
                    friend.to_opaque(self.self_context.clone())?
                );
                return self.add_friend_internal_with_mutation(friend, mutation).await;
            }
        }

        let friend = PhotonFriend::create(id, session_key, remark);
        let mutation = ContactMutation::add(
            revision,
            friend.to_opaque(self.self_context.clone())?
        );
        self.add_friend_internal_with_mutation(friend, mutation).await
    }

    async fn add_friend_internal_with_mutation(
        &self,
        mut friend: PhotonFriend,
        mutation: ContactMutation,
    ) -> Result<()> {
        let request = RPCRequest::contact_mutate(0, mutation);
        let response = self.send_rpccall(self.peer_id(), request).await?;
        let response::Value::ContactMutate(revision) = response else {
            return Err(Error::invalid_input("Unexpected response type"));
        };

        friend.set_revision(revision);
        self.contacts_revision.set(revision);
        if let Err(error) = self.put_contact(friend.contact()).await {
            warn!("Failed to cache added friend: {error}");
            self.contact_sync_needed.set(true);
        }
        Ok(())
    }

    /// Blocks a user by marking their contact as blocked and syncing the change.
    pub(crate) async fn block_user(&self, user_id: &Id) -> Result<PhotonContact> {
        if user_id == self.user_id() {
            return Err(Error::invalid_input("Cannot block yourself"));
        }

        debug!("Blocking user: {}", user_id);

        let revision = self.contacts_revision.get();
        let now = boson_api::as_ms!(SystemTime::now()) as i64;
        let contact = self.repository
            .borrow_mut()
            .load_contact(user_id)
            .unwrap_or_default();

        let (mut contact, mutation) = if let Some(existing) = contact {
            if existing.contact_type() == ContactType::Channel {
                return Err(Error::invalid_input(format!(
                    "Not a user: {user_id} is a channel"
                )));
            }
            if existing.is_blocked() {
                // Already blocked locally: keep the operation idempotent.
                return Ok(existing);
            }

            let mut editor = existing.edit_contact();
            editor.set_blocked(true);
            editor.set_updated_at(now.max(existing.updated_i64()));
            editor.set_revision(revision);

            let contact = editor.build();
            let opaque = contact.to_opaque(&self.user_identity)?;
            let mutation = ContactMutation::update(revision, opaque);
            (contact, mutation)
        } else {
            // Not a contact: an AUTO contact carries the blocked state. It has no
            // session key, so it can never be mistaken for a friend.
            let mut editor = PhotonContact::new(
                *user_id,
                ContactType::Auto, now
            ).edit_contact();

            editor.set_blocked(true);
            editor.set_updated_at(now);
            editor.set_revision(revision);

            let contact = editor.build();
            let opaque = contact.to_opaque(&self.user_identity)?;
            let mutation = ContactMutation::add(revision, opaque);
            (contact, mutation)
        };

        match self.submit_contact_mutation(mutation).await {
            Ok(revision) => {
                contact.set_revision(revision);
                if let Err(error) = self.put_contact(&contact).await {
                    warn!("Caching channel contact failed: {error}");
                    self.contact_sync_needed.set(true);
                }
            }
            Err(error) => {
                warn!("Syncing contact contact failed: {error}");
                self.contact_sync_needed.set(true);
            }
        }

        self.blocked_contacts.borrow_mut().insert(*user_id);
        Ok(contact)
    }

    async fn submit_contact_mutation(&self, mutation: ContactMutation) -> Result<i32> {
        let request = RPCRequest::contact_mutate(0, mutation);
        let response = self.send_rpccall(self.peer_id(), request).await?;
        let response::Value::ContactMutate(revision) = response else {
            return Err(Error::encoding(
                "The response was not a contact revision."));
        };
        if revision < self.contacts_revision.get() {
            return Err(Error::invalid_state(
                "Contact mutation revision is outdated"));
        }

        self.contacts_revision.set(revision);
        Ok(revision)
    }

    fn clear_contacts_cache(&self, revision: i32) {
        if let Err(error) = self.repository.borrow_mut().clear_contacts(revision) {
            warn!("Failed to clear contacts from repository: {error}");
            self.contact_sync_needed.set(true);
        }
        self.blocked_contacts.borrow_mut().clear();
        self.repository.borrow_mut().clear_conversation_cache();
    }

    pub(crate) async fn create_channel(&self, mut nci: NewChannelInfo) -> Result<PhotonChannel> {
        let encrypted_sk = self.self_context
            .borrow_mut()
            .encrypt(nci.session_key())
            .unwrap();

        nci = nci.revised(encrypted_sk);

        debug!("Creating a new channel with info: {:?}", nci);

        let request = RPCRequest::create_channel(0, nci);
        let result = self.send_rpccall(self.peer_id(), request).await?;
        let response::Value::ChannelCreate(ci) = result else {
            let error = Error::encoding(
                "The response was not a channel create response.");
            error!("{error}");
            return Err(error);
        };

        debug!("Channel create response received: {:?}", ci);
        if ci.session_key().is_none() {
            let error = Error::encoding(
                "Channel create response does not contain a session key");
            error!("{error}");
            return Err(error);
        };

        let mut channel = PhotonChannel::from(&ci);
        self.register_channel_contact(&mut channel).await;
        debug!("Channel created successfully: {}", channel.id());
        Ok(channel)
    }

    pub(crate) async fn delete_channel(&self, channel_id: &Id) -> Result<()> {
        let channel = self.require_channel(channel_id)?;
        self.require_channel_owner(&channel)?;

        debug!("Deleting channel with ID: {:?}", channel_id);

        let request = RPCRequest::delete_channel(0);
        let result = self.send_rpccall(channel_id, request).await?;
        let response::Value::ChannelDelete(_) = result else {
            let error = Error::encoding(
                "The response was not a channel delete response.");

            warn!("{error}");
            return Err(error);
        };

        debug!("Channel delete response received for ID: {:?}", channel_id);
        self.remove_channel_contact(channel_id).await;
        Ok(())
    }

    pub(crate) async fn join_channel(&self, ticket: InviteTicket) -> Result<PhotonChannel> {
        if !ticket.is_genuine() {
            return Err(Error::invalid_input("Invite ticket is not genuine"));
        }
        if ticket.is_expired() {
            return Err(Error::invalid_input("Invite ticket is expired"));
        }
        if !ticket.invitee().is_some_and(|id| id == self.user_id()) {
            return Err(Error::invalid_input(
                "Invite ticket is not for this user, only invitee can join the channel"
            ));
        }

        let session_sk = if ticket.is_named_ticket() {
            self.user_identity.decrypt(
                ticket.inviter(),
                ticket.session_key(),
            ).map_err(|_| Error::invalid_input("Invalid session key"))?
        } else {
            ticket.session_key().to_vec()
        };
        let session_kp = signature::KeyPair::try_from(session_sk.as_slice())
            .map_err(|_| Error::invalid_input("Invalid session key"))?;

        let session_id = Id::from(session_kp.public_key());
        if ticket.session_id() != &session_id {
            return Err(Error::invalid_input(
                "Invitation session key does not match session ID"));
        }

        self.self_context.borrow_mut().reset_nonce();
        let encrypted_sk = self.self_context
            .borrow_mut()
            .encrypt(&session_sk)
            .unwrap();

        let revised = ticket.revised(encrypted_sk); // TODO: do we need regenerate signature here ?

        if let Some(channel) = self.get_channel(ticket.channel_id()) {
            if channel.has_session_key() && channel.has_member(self.user_id()) {
                return Err(Error::invalid_state("Already joined the channel"));
            }
        }

        debug!(
            "Sending join channel request for channel ID: {:?}",
            ticket.channel_id()
        );

        let request = RPCRequest::join_channel(0, revised);
        let result = match self.send_rpccall(ticket.channel_id(), request).await {
            Ok(result) => result,
            Err(error) => {
                // The join may still have succeeded when the RPC response is lost;
                // the channel-join notification carries the local state.
                if let Some(channel) = self.get_channel(ticket.channel_id()) {
                    if channel.has_member(self.user_id()) {
                        return Ok(channel);
                    }
                }
                return Err(error);
            }
        };
        let response::Value::ChannelJoin(ci) = result else {
            let error = Error::encoding("The response is not a channel join response");
            warn!("{error}");
            return Err(error);
        };

        debug!(
            "Received channel info for channel ID to request join: {:?}",
            ci.channel_id()
        );

        if ci.session_key().is_none() {
            return Err(Error::encoding(
                "Invalid channel info: session key is missing"));
        }
        if ci.channel_id() != ticket.channel_id() {
            return Err(Error::encoding(
                "Channel ID in response does not match invitation"));
        }
        if ci.session_id() != &session_id {
            return Err(Error::encoding(
                "Channel session ID does not match invitation"));
        }

        let mut channel = PhotonChannel::from(&ci);
        self.register_channel_contact(&mut channel).await;
        Ok(channel)
    }

    pub(crate) async fn leave_channel(&self, channel_id: &Id) -> Result<()> {
        let channel = self.require_channel(channel_id)?;
        if channel.owner() == self.user_id() {
            let error = Error::invalid_state("The owner cannot leave the channel");
            warn!("{error}");
            return Err(error);
        }

        debug!(
            "Sending leave channel request for channel ID: {:?}",
            channel_id
        );

        let request = RPCRequest::leave_channel(0);
        let result = self.send_rpccall(channel_id, request).await?;
        let response::Value::ChannelLeave(_) = result else {
            let error = Error::encoding("The response is not a channel leave response");
            warn!("{error}");
            return Err(error);
        };

        self.remove_channel_contact(channel_id).await;
        Ok(())
    }

    fn require_channel(&self, channel_id: &Id) -> Result<PhotonChannel> {
        self.get_channel(channel_id).ok_or_else(|| {
            Error::invalid_state(format!("Channel {channel_id} does not exist"))
        })
    }

    fn require_channel_owner(&self, channel: &PhotonChannel) -> Result<()> {
        if channel.owner() != self.user_id() {
            return Err(Error::invalid_state(
                "Only the owner can perform this operation"));
        }
        Ok(())
    }

    async fn register_channel_contact(&self, channel: &mut PhotonChannel) {
        // Save locally first so the channel is usable before cross-device sync completes.
        if let Err(error) = self.put_channel(channel) {
            warn!("Caching new channel contact failed: {error}");
            self.contact_sync_needed.set(true);
        }

        let opaque = match channel.to_opaque(&self.user_identity) {
            Ok(opaque) => opaque,
            Err(error) => {
                warn!("Encoding channel contact to opaque failed: {error}");
                self.contact_sync_needed.set(true);
                return;
            }
        };
        let mutation = ContactMutation::add(
            self.contacts_revision.get(),
            opaque
        );
        match self.submit_contact_mutation(mutation).await {
            Ok(revision) => {
                channel.set_revision(revision);
                if let Err(error) = self.put_channel(channel) {
                    warn!("Caching channel contact failed: {error}");
                    self.contact_sync_needed.set(true);
                }
            }
            Err(error) => {
                warn!("Syncing channel contact failed: {error}");
                self.contact_sync_needed.set(true);
            }
        }
    }

    async fn remove_channel_contact(&self, channel_id: &Id) {
        let mutation = ContactMutation::remove(
            self.contacts_revision.get(),
            vec![*channel_id],
        );
        if let Err(error) = self.submit_contact_mutation(mutation).await {
            warn!("Failed to sync channel contact removal: {error}");
            self.contact_sync_needed.set(true);
        }
        self.remove_contact(channel_id).await;
    }

    pub(crate) async fn create_invite_ticket(
        &self,
        channel_id: &Id,
        invitee: Option<Id>,
    ) -> Result<InviteTicket> {
        let channel = self.require_channel(channel_id)?;
        let Some(member) = channel.member(self.user_id()) else {
            return Err(Error::invalid_state("Not a member of the channel"));
        };
        if let Some(ref invitee) = invitee {
            if channel.has_member(invitee) {
                return Err(Error::invalid_input(
                    "The invitee is already a channel member"));
            }
        }
        match channel.permission() {
            Permission::Public | Permission::MemberInvite => {
                if member.is_banned() {
                    return Err(Error::invalid_state(
                        "You are banned from the channel"));
                }
            }
            Permission::ModeratorInvite => {
                if !member.is_moderator() && !member.is_owner() {
                    return Err(Error::invalid_state(
                        "You are not a moderator of the channel"));
                }
            }
            Permission::OwnerInvite => {
                if !member.is_owner() {
                    return Err(Error::invalid_state(
                        "Insufficient permission: only the channel owner can invite"));
                }
            }
        }

        self.self_context.borrow_mut().reset_nonce();
        let session_sk = self.self_context
            .borrow_mut()
            .decrypt(channel.session_key())?;
        let session_kp = signature::KeyPair::try_from(session_sk.as_slice())
            .map_err(|error| Error::encoding(
                format!("Failed to create session key: {error}")))?;
        let session_id = Id::from(session_kp.public_key());

        let encrypted_sk = if let Some(ref invitee) = invitee {
            self.user_identity.encrypt(invitee, session_sk.as_slice())?
        } else {
            session_sk
        };

        InviteTicket::new(
            self.user_identity.as_ref(),
            *channel_id,
            session_id,
            invitee,
            encrypted_sk,
        )
    }

    pub(crate) async fn transfer_channel_ownership(
        &self,
        channel_id: &Id,
        new_owner: Id,
    ) -> Result<()> {
        let mut channel = self.require_channel(channel_id)?;
        if channel.owner() != self.user_id() {
            return Err(Error::invalid_state(
                "Only the channel owner can transfer ownership"));
        }
        channel.try_load_members()?;

        let Some(target) = channel.member(&new_owner) else {
            return Err(Error::invalid_state(
                "New owner is not a member of the channel"));
        };
        if target.is_banned() {
            return Err(Error::invalid_state(
                "New owner is banned from the channel"));
        }
        if &new_owner == channel.owner() {
            return Err(Error::invalid_input(
                "The new owner is already the channel owner"));
        }

        let request = RPCRequest::transfer_channel_ownership(0, new_owner);
        let result = self.send_rpccall(channel_id, request).await?;
        let response::Value::ChannelOwnershipTransfer(_) = result else {
            let error = Error::encoding(
                "Response is not of ChannelOwnershipTransfer response");

            warn!("{error}");
            return Err(error);
        };

        let updated = channel.edit_channel()
            .set_owner(new_owner)
            .build();

        if let Err(error) = self.repository
            .borrow_mut()
            .put_channel_locally(&updated)
        {
            warn!("Failed to cache transferred channel owner: {error}");
            self.contact_sync_needed.set(true);
        }
        Ok(())
    }

    pub(crate) async fn rotate_channel_session_key(
        &self,
        channel_id: Id,
        session_key: Option<Vec<u8>>,
    ) -> Result<()> {
        let channel = self.require_channel(&channel_id)?;
        if channel.owner() != self.user_id() {
            return Err(Error::invalid_state(
                "Only the channel owner can rotate the session key"));
        }

        let session_kp = match session_key {
            Some(bytes) => signature::KeyPair::try_from(bytes.as_slice())
                .map_err(|_| Error::invalid_input("Invalid session key"))?,
            None => signature::KeyPair::random(),
        };

        let conversation = self.conversation_or_create(&channel_id).await?;
        let encrypted_key = {
            let mut conversation = conversation.borrow_mut();
            let current_session = self.ensure_session_context(&mut conversation)?;
            current_session
                .tx_crypto_context()?
                .encrypt(session_kp.private_key().as_bytes())?
        };
        let session_id = Id::from(session_kp.public_key());

        self.self_context.borrow_mut().reset_nonce();
        let encrypted_sk = self.self_context
            .borrow_mut()
            .encrypt(session_kp.private_key().as_ref())
            .unwrap();

        let rotation = ChannelSessionKeyRotation::new(
            session_id,
            encrypted_key
        );
        let request = RPCRequest::rotate_channel_session_key(0, rotation);
        let result = self.send_rpccall(&channel_id, request).await?;
        let response::Value::ChannelSessionKeyRotate(_) = result else {
            let error = Error::encoding(
                "Unexpected response for rotate_channel_session_key");
            warn!("{error}");
            return Err(error);
        };

        let updated = channel.edit_channel()
            .set_session_key(Some(encrypted_sk))
            .build();
        if let Err(error) = self.put_channel(&updated) {
            warn!("Failed to cache rotated channel session: {error}");
            self.contact_sync_needed.set(true);
        }
        Ok(())
    }

    pub(crate) async fn update_channel_info(&self, channel: PhotonChannel) -> Result<()> {
        let origin = self.require_channel(channel.id())?;
        if origin.owner() != self.user_id() {
            return Err(Error::invalid_state(
                "Only the channel owner can update channel information"));
        }
        if origin == channel {
            return Err(Error::invalid_input(
                "Channel information has not changed"));
        }

        let mut changes = ChannelInfoUpdate::new();
        if origin.permission() != channel.permission() {
            changes = changes.set_permission(channel.permission());
        }
        if origin.name() != channel.name() {
            changes = changes.set_name(channel.name().map(ToString::to_string));
        }
        if origin.notice().as_deref() != channel.notice() {
            changes = changes.set_notice(channel.notice().map(ToString::to_string));
        }
        if origin.is_announced() != channel.is_announced() {
            changes = changes.set_announce(channel.is_announced());
        }

        if changes.is_empty() {
            return Err(Error::invalid_input(
                "Channel information has not changed"));
        }

        let request = RPCRequest::update_channel_info(0, changes);
        let result = self.send_rpccall(channel.id(), request).await?;
        let response::Value::ChannelInfoUpdate(_) = result else {
            let error = Error::encoding(
                "Expected ChannelInfoUpdate response"
            );
            warn!("{error}");
            return Err(error);
        };

        if let Err(error) = self.repository
            .borrow_mut()
            .put_channel_locally(&channel)
        {
            warn!("Failed to cache updated channel information: {error}");
            self.contact_sync_needed.set(true);
        }
        Ok(())
    }

    pub(crate) async fn set_channel_members_role(
        &self,
        channel_id: &Id,
        members: Vec<Id>,
        role: Role,
    ) -> Result<()> {
        if members.is_empty() {
            return Err(Error::invalid_input("No members specified"));
        }
        if role == Role::Owner || role == Role::Banned {
            return Err(Error::invalid_input(
                "Owner and Banned roles cannot be assigned"));
        }

        let mut channel = self.require_channel(channel_id)?;
        self.require_channel_moderator(&mut channel)?;

        let request = RPCRequest::update_channel_members_role(0, members, role);
        let result = self.send_rpccall(channel_id, request).await?;
        let response::Value::ChannelMembersRoleUpdate(ids) = result else {
            let error = Error::encoding(
                "Unexpected response for ChannelMembersRoleUpdate response"
            );
            warn!("{error}");
            return Err(error);
        };

        if !ids.is_empty() {
            channel.invalidate_members();
            if let Err(error) = self.repository
                .borrow_mut()
                .update_channel_members_role(channel_id, &ids, role as i32)
            {
                warn!("Failed to cache channel member roles: {error}");
                self.contact_sync_needed.set(true);
            }
        }
        Ok(())
    }

    pub(crate) async fn ban_channel_members(
        &self,
        channel_id: &Id,
        members: Vec<Id>
    ) -> Result<()> {
        if members.is_empty() {
            return Err(Error::invalid_input("No members specified"));
        }

        let mut channel = self.require_channel(channel_id)?;
        self.require_channel_moderator(&mut channel)?;

        let request = RPCRequest::ban_channel_members(0, members);
        let result = self.send_rpccall(channel_id, request).await?;
        let response::Value::ChannelMembersBan(ids) = result else {
            let error = Error::encoding(
                "Unexpected response for ban_channel_members"
            );
            warn!("{error}");
            return Err(error);
        };

        if !ids.is_empty() {
            channel.invalidate_members();
            if let Err(error) = self.repository
                .borrow_mut()
                .update_channel_members_role(channel_id, &ids, Role::Banned as i32)
            {
                warn!("Failed to cache banned channel members: {error}");
                self.contact_sync_needed.set(true);
            }
        }
        Ok(())
    }

    pub(crate) async fn unban_channel_members(
        &self,
        channel_id: &Id,
        members: Vec<Id>,
    ) -> Result<()> {
        if members.is_empty() {
            return Err(Error::invalid_input("No members specified"));
        }

        let mut channel = self.require_channel(channel_id)?;
        self.require_channel_moderator(&mut channel)?;

        let request = RPCRequest::unban_channel_members(0, members);
        let result = self.send_rpccall(channel_id, request).await?;
        let response::Value::ChannelMembersUnban(ids) = result else {
            let error = Error::encoding(
                "Unexpected response for unban_channel_members"
            );
            warn!("{error}");
            return Err(error);
        };

        if !ids.is_empty() {
            channel.invalidate_members();
            if let Err(error) = self.repository
                .borrow_mut()
                .update_channel_members_role(channel_id, &ids, Role::Member as i32)
            {
                warn!("Failed to cache unbanned channel members: {error}");
                self.contact_sync_needed.set(true);
            }
        }
        Ok(())
    }

    pub(crate) async fn remove_channel_members(
        &self,
        channel_id: &Id,
        members: Vec<Id>,
    ) -> Result<()> {
        if members.is_empty() {
            return Err(Error::invalid_input("No members specified"));
        }

        let mut channel = self.require_channel(channel_id)?;
        self.require_channel_moderator(&mut channel)?;

        let request = RPCRequest::remove_channel_members(0, members);
        let result = self.send_rpccall(channel_id, request).await?;
        let response::Value::ChannelMembersRemove(ids) = result else {
            let error = Error::encoding(
                "Unexpected response for remove_channel_members"
            );
            warn!("{error}");
            return Err(error);
        };

        if !ids.is_empty() {
            channel.invalidate_members();
            if let Err(error) = self.repository
                .borrow_mut()
                .remove_channel_members(channel_id, &ids)
            {
                warn!("Failed to cache removed channel members: {error}");
                self.contact_sync_needed.set(true);
            }
        }
        Ok(())
    }

    fn require_channel_moderator(&self, channel: &mut PhotonChannel) -> Result<()> {
        channel.try_load_members()?;
        let Some(member) = channel.member(self.user_id()) else {
            return Err(Error::invalid_state("Not a member of the channel"));
        };
        if !member.is_owner() && !member.is_moderator() {
            return Err(Error::invalid_state(
                "Only a channel owner or moderator"));
        }
        Ok(())
    }

    pub(crate) async fn get_contact(&self, id: &Id) -> Option<PhotonContact> {
        self.repository
            .borrow_mut()
            .load_contact(id)
            .unwrap_or_default()
    }

    pub(crate) async fn get_contacts(&self) -> Vec<PhotonContact> {
        self.repository
            .borrow_mut()
            .load_contacts()
            .unwrap_or_default()
    }

    pub(crate) async fn update_contact(&self, contact: PhotonContact) -> Result<()> {
        let contact_id = contact.id();
        let Some(origin) = self.get_contact(contact_id).await else {
            return Err(Error::invalid_state(format!(
                "Contact {} is not existing", contact_id)));
        };

        if origin.remark() == contact.remark()
            && origin.tags() == contact.tags()
            && origin.is_muted() == contact.is_muted()
            && origin.is_blocked() == contact.is_blocked()
        {
            return Err(Error::invalid_state("No changes detected"));
        }

        if contact.revision() < origin.revision() {
            return Err(Error::invalid_state(
                "Updated contact version is older than the current version",
            ));
        }

        let mut editor = origin.edit_contact();
        if let Some(remark) = contact.remark() {
            editor.set_remark(remark.to_string());
        }
        if let Some(tags) = contact.tags() {
            editor.set_tags(tags.to_string());
        }
        editor.set_muted(contact.is_muted());
        editor.set_blocked(contact.is_blocked());

        let mut updated = editor.build();
        let mutation = ContactMutation::update(
            self.contacts_revision.get(),
            updated.to_opaque(&self.user_identity)?,
        );

        let revision = self.submit_contact_mutation(mutation).await?;

        updated.set_revision(revision.max(origin.revision().saturating_add(1)));
        if updated.is_blocked() {
            self.blocked_contacts.borrow_mut().insert(*updated.id());
        } else {
            self.blocked_contacts.borrow_mut().remove(updated.id());
        }
        if let Err(error) = self.put_contact(&updated).await {
            warn!("Failed to cache updated contact: {error}");
            self.contact_sync_needed.set(true);
        }
        Ok(())
    }

    pub(crate) async fn remove_contacts(&self, contact_ids: &[Id]) -> Result<()> {
        if contact_ids.is_empty() {
            return Err(Error::invalid_input("No contact IDs specified"));
        }

        let mutation = ContactMutation::remove(
            self.contacts_revision.get(),
            contact_ids.to_vec(),
        );
        let revision = self.submit_contact_mutation(mutation).await?;

        self.remove_contacts_cache(revision, contact_ids);
        Ok(())
    }

    fn remove_contacts_cache(&self, revision: i32, contact_ids: &[Id]) {
        if let Err(error) = self.repository
            .borrow_mut()
            .remove_contacts(revision, contact_ids)
        {
            warn!("Failed to remove contacts from repository: {error}");
            self.contact_sync_needed.set(true);
        }
        for contact_id in contact_ids {
            if let Err(error) = self
                .repository
                .borrow_mut()
                .remove_channel(revision, contact_id)
            {
                warn!("Failed to remove channel {contact_id} from repository: {error}");
                self.contact_sync_needed.set(true);
            }
            self.repository.borrow_mut().remove_conversation_cache(contact_id);
            self.blocked_contacts.borrow_mut().remove(contact_id);
        }
    }

    pub(crate) async fn clear_contacts(&self) -> Result<()> {
        let revision = self.contacts_revision.get();
        let mutation = ContactMutation::clear(revision);
        let confirmed = self.submit_contact_mutation(mutation).await?;

        self.clear_contacts_cache(confirmed);
        Ok(())
    }

    pub(crate) async fn send_content_message(
        &self,
        recipient: Id,
        content: PhotonContent,
    ) -> Result<Message> {
        let message = self.build_content_message(recipient, content)?;
        self.deliver_content_message(message).await
    }

    fn build_content_message(
        &self,
        recipient: Id,
        content: PhotonContent,
    ) -> Result<PhotonMessage> {
        let timestamp = self.origin_timestamp();
        let message_id = PhotonMessage::message_id(self.device_id(), timestamp)?;
        Ok(PhotonMessage::content(
            message_id,
            recipient,
            timestamp,
            content,
        ))
    }

    async fn deliver_content_message(&self, mut message: PhotonMessage) -> Result<Message> {
        let recipient = *message.recipient();
        if self.blocked_contacts.borrow().contains(&recipient) {
            return Err(Error::invalid_state(
                "Cannot send a message to a blocked contact"));
        }

        message.set_conversation_id(recipient);
        message.set_from(*self.user_id());
        self.repository.borrow_mut().put_message(&mut message)?;

        let content_bytes = message.payload_as_bytes();
        let conversation = self.conversation_or_create(&recipient).await?;
        let encrypted = {
            let mut conversation = conversation.borrow_mut();
            let session = self.ensure_session_context(&mut conversation)?;
            session.tx_crypto_context()?.encrypt(content_bytes)?
        };

        let (_, payload) = super::publish::seal_for(
            &self.user_identity,
            self.device_id(),
            &self.service_context,
            &recipient,
            MessageType::Content as i32,
            message.created_ms(),
            encrypted,
            None,
            "content",
        )?;
        let mqtt: mqtt::Client = self
            .mqtt_client
            .borrow()
            .clone()
            .ok_or_else(|| Error::invalid_state("Messaging client is not running"))?;
        super::publish::publish_outbox(&mqtt, payload, "message").await?;

        message.set_sent(boson_api::as_ms!(SystemTime::now()) as i64);
        if let Err(error) = self.repository.borrow_mut().update_message_sent_time(&message) {
            warn!("Failed to cache sent message time: {error}");
            self.contact_sync_needed.set(true);
        }

        let contact = self.repository
            .borrow_mut()
            .load_contact(&recipient)
            .unwrap_or_default()
            .map(|contact| Box::new(contact) as Contact)
            .unwrap_or_else(|| {
                Box::new(PhotonContact::new(
                    recipient,
                    ContactType::Auto,
                    message.created_ms(),
                )) as Contact
            });
        let _ = contact;
        conversation.borrow_mut().update(message.clone())?;
        Ok(Box::new(message))
    }
}
