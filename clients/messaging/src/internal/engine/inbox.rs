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
    collections::{HashMap, HashSet},
    future::Future,
    pin::Pin,
    rc::Rc,
    time::{SystemTime},
    slice,
};
use futures::{
    stream::FuturesUnordered,
    FutureExt,
};
use serde::Deserialize;
use serde_cbor::Value;
use log::{debug, error, info, warn, trace};
use rumqttc::Publish;

use boson_api::{
    signature,
    CryptoIdentity,
    Id,
    Identity,
};

use crate::{
    ChannelHandler,
    ChannelMember,
    ChannelMemberHandler,
    Error,
    FriendRequestHandler,
    MessageHandler,
    MessageOriginated,
    Result,
    channel::{Permission, Role},
    contact::{ContactHandler, ContactType},
    MessageType,
};
use crate::internal::{
    ContactMutation,
    ContactSync,
    PhotonFriendRequest,
    PhotonContent,
    MutationData,
    OpaqueContact,
    PhotonChannel,
    PhotonChannelMember,
    PhotonContact,
    PhotonMessage,
    SyncType,
    Topic,
    handshake::{self, Handshake},
    notification::{self, Notification},
    rpc::request::RPCRequest,
    rpc::response,
};
use super::ClientEngine;
use super::mqtt::MAX_INCOMING_PACKET_SIZE;

const MESSAGE_VERSION: u8 = 2;

#[derive(Deserialize)]
pub(super) struct ChannelContactInfo {
    #[serde(rename = "o")]
    pub(super) owner: Id,
    #[serde(rename = "p")]
    pub(super) permission: i32,
    #[serde(rename = "nt", default)]
    pub(super) notice: Option<String>,
    #[serde(rename = "a", default)]
    pub(super) announced: bool,
}

pub(super) struct DecodedContact {
    pub(super) contact: PhotonContact,
    pub(super) channel: Option<PhotonChannel>,
}

pub(super) struct ContactState {
    pub(super) contacts: HashMap<Id, PhotonContact>,
    pub(super) channels: HashMap<Id, PhotonChannel>,
    pub(super) revision: i32,
    pub(super) cleared: bool,
}

impl ClientEngine {
    /// Decodes a raw MQTT publish into a `(Topic, PhotonMessage)` pair and
    /// schedules it for [`dispatch`](Self::dispatch).
    pub(super) fn on_publish(
        self: &Rc<Self>,
        publish: Publish,
        pending: &mut FuturesUnordered<Pin<Box<dyn Future<Output = ()>>>>,
    ) {
        debug!(
            "Received publish message on topic '{}', QoS: {:?}, payload size: {} bytes",
            publish.topic,
            publish.qos,
            publish.payload.len()
        );

        let (topic, message) = match self.try_on_publish(publish) {
            Ok(v) => v,
            Err(e) => {
                warn!("Failed to decode publish: {}", e);
                return;
            }
        };

        let cloned_server = self.clone();
        pending.push(
            async move {
                cloned_server.dispatch(topic, message).await;
            }.boxed_local()
        );
    }

    fn try_on_publish(
        self: &Rc<Self>,
        publish: Publish,
    ) -> Result<(Topic, PhotonMessage)> {
        if publish.payload.len() > MAX_INCOMING_PACKET_SIZE {
            error!("Ignored MQTT message on '{}': payload {} exceeds incoming packet size limit {}",
                 publish.topic, publish.payload.len(), MAX_INCOMING_PACKET_SIZE);
            return Err(Error::encoding(format!(
                "Ignored MQTT message on '{}': payload exceeds incoming packet size limit",
                publish.topic
            )));
        }
        let topic = publish
            .topic
            .parse::<Topic>()
            .map_err(|_| {
                Error::encoding(format!(
                    "Ignored MQTT message on '{}': unexpected topic",
                    publish.topic
                ))
            })?;

        let payload = self
            .service_context
            .borrow()
            .decrypt(&publish.payload)
            .map_err(|_| {
                Error::encoding(format!(
                    "Ignored MQTT message on '{}': decryption failed",
                    publish.topic
                ))
            })?;

        let message: PhotonMessage = serde_cbor::from_slice(&payload)
            .map_err(|_| Error::encoding(format!(
                "Ignored MQTT message on '{}': deserialization of Photon message failed",
                publish.topic
            )))?;

        if message.version() != MESSAGE_VERSION as i32 {
            return Err(Error::encoding(format!(
                "Ignored MQTT message on '{}': unsupported message version",
                publish.topic
            )));
        }

        Ok((topic, message))
    }

    pub(super) async fn dispatch(
        &self,
        topic: Topic,
        mut message: PhotonMessage
    ) {
        message.set_received();

        let Some(from) = message.from().copied() else {
            warn!("Incoming message has no sender, ignoring it");
            return;
        };
        let recipient = message.recipient();
        let msg_type  = message.message_type();

        match topic {
            Topic::UserInbox => {
                if msg_type == MessageType::Control {
                    warn!("Received {msg_type} message from user inbox, ignoring it");
                    return;
                }
                let conv_id = if recipient == self.user_id() {
                    from
                } else {
                    *recipient
                };
                message.set_converstation_id(conv_id);
            }
            Topic::UserOutbox => {
                if msg_type == MessageType::Control {
                    warn!("Received {msg_type} message from user outbox, ignoring it");
                    return;
                }
                message.set_converstation_id(*recipient);
            }
            Topic::DeviceInbox => {
                if msg_type != MessageType::Control {
                    warn!("Received {msg_type} message from device inbox, ignoring it");
                    return;
                }
                message.set_converstation_id(*recipient);
            }
            _ => {
                warn!("Received {msg_type} message from unsupported topic, ignoring it");
                return;
            }
        }

        if let Err(error) = self.check_and_decrypt_message(&mut message).await {
            warn!("{error}");
            return;
        }

        let _ = match topic {
            Topic::UserInbox => self.process_inbox_message(message, &from).await,
            Topic::DeviceInbox => { self.on_device_inbox_message(message, &from); Ok(()) },
            Topic::UserOutbox => self.process_outbox_message(message, &from).await,
            Topic::DeviceOutbox => {
                warn!("Ignoring message from device outbox");
                return;
            }
        }.map_err(|error| warn!("{error}"));
    }

    async fn check_and_decrypt_message(&self, message: &mut PhotonMessage) -> Result<()> {
        let from = *message.from_or_throw()?;
        let recipient = *message.recipient();
        let message_type = message.message_type();
        let payload = match std::mem::replace(&mut message.payload, Value::Null) {
            Value::Bytes(payload) => payload,
            other => {
                message.payload = other;
                return Err(Error::encoding("Message payload is not binary"));
            }
        };

        let decrypted = match message_type {
            MessageType::Content => {
                let Some(conversation_id) = message.conversation_id() else {
                    return Err(Error::invalid_state(
                        "Received a message with no conversation Id",
                    ));
                };
                let Some(contact) = self.get_contact(&conversation_id).await else {
                    return Err(Error::invalid_state(format!(
                        "Received a message for unknown contact {conversation_id}"
                    )));
                };

                if contact.is_blocked() {
                    return Err(Error::invalid_state(
                        "Received a message from a blocked contact",
                    ));
                }
                if contact.contact_type() == ContactType::Auto {
                    return Err(Error::invalid_state(
                        "Received a message from a contact of no friend.",
                    ));
                }

                // A blocked user's messages in a channel are still delivered: the channel is a shared
				// conversation, and dropping one member's messages would leave holes (replies without
				// what they answer) and a view that differs from the other members'. The channel's own
				// crypto context (looked up below via `conversation_id`, the channel id) already handles
				// per-sender decryption through `rx_crypto_context_for`.


                let conversation = self.conversation_or_create(&conversation_id).await?;
                let mut conversation = conversation.borrow_mut();
                let session = self.ensure_session_context(&mut conversation)?;
                if from == *self.user_id() {
                    session.tx_crypto_context()?.decrypt(&payload)?
                } else {
                    session.rx_crypto_context_for(&from)?.decrypt(&payload)?
                }
            }
            MessageType::Control | MessageType::State => {
                if from == *self.peer_id() {
                    payload
                } else if recipient == *self.user_id() {
                    self.user_identity.decrypt(&from, &payload).map_err(|error| {
                        Error::authentication(format!("Decrypting {message_type:?} failed: {error}"))
                    })?
                } else {
                    let channel = self.get_channel(&recipient).ok_or_else(|| {
                        Error::invalid_state(format!("Received a {message_type:?} from unknown channel {recipient}"))
                    })?;
                    if channel.is_blocked() {
                        return Err(Error::invalid_state("Received a message from a blocked channel"));
                    }
                    let conversation = self.conversation_or_create(&recipient).await?;
                    let mut conversation = conversation.borrow_mut();
                    let session = self.ensure_session_context(&mut conversation)?;
                    session.rx_crypto_context()?.decrypt(&payload)?
                }
            }
            MessageType::Handshake => {
                let friend_id = if from == *self.user_id() { &recipient } else { &from };
                self.user_identity.decrypt(&friend_id, &payload).map_err(|error| {
                    Error::authentication(format!("Decrypting handshake failed: {error}"))
                })?
            }
        };

        message.payload = Value::Bytes(decrypted);
        Ok(())
    }

    fn on_device_inbox_message(&self, message: PhotonMessage, from: &Id) {
        self.try_on_device_inbox_message(message, from)
            .map_err(|error| warn!("{error}"))
            .ok();
    }

    async fn process_inbox_message(&self, message: PhotonMessage, from: &Id) -> Result<()> {
        match message.message_type() {
            MessageType::Content  => {
                self.process_incoming_content_message(message, from).await
            }
            MessageType::State  => {
                self.process_state_message(message, &from).await
            }
            MessageType::Handshake  => {
                self.process_incoming_handshake(&message, &from).await;
                Ok(())
            }
            MessageType::Control  => {
                warn!("Ignoring control message from user inbox");
                Ok(())
            }
        }
    }

    async fn process_outbox_message(&self, message: PhotonMessage, from: &Id) -> Result<()> {
        match message.message_type() {
            MessageType::Handshake => {
                self.process_outgoing_handshake(message, &from).await;
                Ok(())
            }
            MessageType::Content => {
                self.on_outbox_content_message(message, from);
                Ok(())
            }
            _ => {
                warn!("Ignoring unsupported message type from user outbox");
                Ok(())
            }
        }
    }

    fn on_outbox_content_message(&self, message: PhotonMessage, from: &Id) {
        if from != self.user_id() {
            warn!("Outbox message has an unexpected sender");
            return;
        }
        self.process_outgoing_content_message(message, *from);
    }

    fn try_on_device_inbox_message(&self, message: PhotonMessage, from: &Id) -> Result<()> {
        if message.message_type() != MessageType::Control {
            return Err(Error::encoding(
                "Ignoring non-control message from device inbox"
            ));
        }
        if message.recipient() != self.user_id()
            && message.recipient() != self.device_id()
        {
            return Err(Error::encoding(
                "Ignoring device RPC response for another device"
            ));
        }
        let Value::Bytes(payload) = message.payload else {
            return Err(Error::encoding(
                "Rpc response payload is not binary, ignoring message"
            ));
        };

        self.process_control_message(&payload, from)
    }

    fn process_control_message(&self, payload: &[u8], from: &Id) -> Result<()> {
        let response = response::RpcResponse::deserialize(payload)?;
        trace!("Received rpc response: {}", response.id());
        self.pending_calls.respond(response, from)
    }

    async fn process_state_message(&self, message: PhotonMessage, from: &Id) -> Result<()> {
        // Step 1: Decode the notification envelope.
        let Value::Bytes(payload) = &message.payload else {
            warn!("Notification payload from {from} is not binary, ignored");
            return Ok(());
        };
        let notification = match Notification::parse(payload) {
            Ok(notification) => notification,
            Err(error) => {
                warn!("Failed to parse notification from {from}: {error}");
                return Ok(());
            }
        };

        // Step 2: Suppress notifications echoed by this device.
        if notification.source() == self.user_id()
            && notification.is_originated(self.device_id())
        {
            trace!("The notification originated by this device, ignored");
            return Ok(());
        }

        // Step 3: Classify by target.
        if self.peer_id() == from {
            if let Err(error) = self.process_peer_notification(notification).await {
                warn!("Failed to process peer notification: {error}");
            }
            return Ok(());
        }

        // Step 4: Resolve the channel, bootstrapping it for a join notification.
        let channel = match self.get_channel(from) {
            Some(channel) => channel,
            None => {
                let notification::Body::ChannelJoin(info) = notification.body() else {
                    warn!("Received a notification for unknown channel {from}, ignored");
                    return Ok(());
                };
                if info.session_key().is_none() {
                    warn!("Received a channel join notification without a session key from {from}, ignored");
                    return Ok(());
                }
                let channel = PhotonChannel::from(info);
                if let Err(error) = self.put_channel(&channel) {
                    warn!("Failed to create channel contact for {from}: {error}");
                    self.contact_sync_needed.set(true);
                    return Ok(());
                }
                match self.get_channel(from) {
                    Some(channel) => channel,
                    None => {
                        warn!("Failed to load created channel contact for {from}, ignored");
                        return Ok(());
                    }
                }
            }
        };

        // Step 5: Apply the channel notification.
        if let Err(error) = self.process_channel_notification(notification, channel).await {
            warn!("Failed to process channel notification from {from}: {error}");
        }
        Ok(())
    }

    async fn process_peer_notification(&self, notification: Notification) -> Result<()> {
        match notification.body() {
            notification::Body::SessionNew(session) => {
                self.listeners.on_new_session(session.clone());
                Ok(())
            }
            notification::Body::ContactSync(sync) => {
                if let Err(error) = self.apply_contact_sync(sync).await {
                    warn!("Failed to apply contact synchronization: {error}");
                    return Ok(());
                }
                if self.connected.get() && !self.stopping.get() && !self.ready.replace(true) {
                    info!("Messaging session is ready");
                    self.listeners.on_ready();
                }
                Ok(())
            }
            notification::Body::ChannelCreate(info) => {
                let Some(_) = info.session_key() else {
                    warn!("Received a channel create notification without a session key, ignored");
                    return Ok(());
                };
                trace!("Channel {} created", info.channel_id());

                let new_channel = PhotonChannel::from(info);
                let channel = match self.get_channel(info.channel_id()) {
                    Some(existing) => existing,
                    None => {
                        self.self_context.borrow_mut().reset_nonce();
                        let session_sk = match self.self_context
                            .borrow_mut()
                            .decrypt(new_channel.session_key())
                        {
                            Ok(key) => key,
                            Err(error) => {
                                warn!("Failed to decrypt created channel session key: {error}");
                                return Ok(());
                            }
                        };
                        let session_identity = match CryptoIdentity::try_from(session_sk.as_slice()) {
                            Ok(identity) => identity,
                            Err(error) => {
                                warn!("Invalid created channel session key: {error}");
                                self.contact_sync_needed.set(true);
                                return Ok(());
                            }
                        };
                        if info.session_id() != session_identity.id() {
                            warn!("Created channel session ID does not match its session key, ignored");
                            self.contact_sync_needed.set(true);
                            return Ok(());
                        }
                        if let Err(error) = self.put_channel(&new_channel) {
                            warn!("Failed to cache created channel: {error}");
                            self.contact_sync_needed.set(true);
                            return Ok(());
                        }
                        new_channel
                    }
                };

                self.listeners.on_channel_created(channel);
                Ok(())
            }
            body => {
                warn!("Received an unknown peer notification: {body:?}");
                Ok(())
            }
        }
    }

    async fn process_channel_notification(
        &self,
        notification: Notification,
        mut channel: PhotonChannel
    ) -> Result<()> {
        // Step 1: Classify the channel event.
        let channel_id = *channel.id();
        match notification.body() {
            notification::Body::ChannelDeletion => {
                trace!("Channel {} deleted", channel_id);

                // Step 2: Apply local cleanup; failures are recoverable by resync.
                if let Err(error) = self.repository
                    .borrow_mut()
                    .remove_contact_locally(&channel_id)
                {
                    warn!("Failed to remove deleted channel {channel_id} locally: {error}");
                    self.contact_sync_needed.set(true);
                }
                if let Err(error) = self.remove_contacts_internal(&[channel_id]).await {
                    warn!("Failed to sync channel {channel_id} deletion: {error}");
                    self.contact_sync_needed.set(true);
                }

                // Step 3: Notify after applying the remote fact.
                self.listeners.on_channel_deleted(channel);
            }
            notification::Body::ChannelJoin(info) => {
                trace!("Channel {} joined", channel_id);

                // Step 2: Save the joined channel and its members.
                if self.get_channel(&channel_id).is_none() {
                    if let Err(error) = self.repository
                        .borrow_mut()
                        .put_channel_locally(&channel)
                    {
                        warn!("Failed to cache joined channel {channel_id}: {error}");
                        self.contact_sync_needed.set(true);
                    }
                }
                if !info.members().is_empty() {
                    if let Err(error) = self.repository
                        .borrow_mut()
                        .put_channel_members(&channel_id, info.members())
                    {
                        warn!("Failed to cache members for joined channel {channel_id}: {error}");
                        self.contact_sync_needed.set(true);
                    }
                }

                // Step 3: Notify listeners.
                self.listeners.on_joined_channel(channel);
            }
            notification::Body::ChannelLeave => {
                trace!("Channel {} left", channel_id);

                // Step 2: Remove the local channel.
                if let Err(error) = self.repository
                    .borrow_mut()
                    .remove_channel_locally(&channel_id)
                {
                    warn!("Failed to remove left channel {channel_id} locally: {error}");
                    self.contact_sync_needed.set(true);
                }

                // Step 3: Notify listeners.
                self.listeners.on_left_channel(channel);
            }
            notification::Body::ChannelOwnershipTransfer(new_owner_id) => {
                trace!("Channel {} ownership transfer to {}", channel_id, new_owner_id);

                // Step 2: Refresh the channel if its member snapshot is stale.
                if let Err(error) = channel.try_load_members() {
                    warn!("Failed to load members for channel {channel_id}: {error}");
                    return Ok(());
                }
                let old_owner_id = *channel.owner();
                let old_owner = channel.member(channel.owner());
                let new_owner = channel.member(new_owner_id);

                if old_owner.is_none() || new_owner.is_none() {
                    warn!("Channel {channel_id} ownership snapshot is stale, refreshing");
                    match self.refresh_channel(&channel).await {
                        Ok(refreshed) => channel = refreshed,
                        Err(error) => {
                            warn!("Failed to refresh channel {channel_id}: {error}");
                            self.contact_sync_needed.set(true);
                            return Ok(());
                        }
                    }
                } else {
                    let result = self.repository
                        .borrow_mut()
                        .update_channel_ownership(&channel_id, &old_owner_id, new_owner_id);
                    if let Err(error) = result {
                        warn!("Failed to update ownership for channel {channel_id}: {error}");
                        match self.refresh_channel(&channel).await {
                            Ok(refreshed) => channel = refreshed,
                            Err(error) => {
                                warn!("Failed to refresh channel {channel_id}: {error}");
                                self.contact_sync_needed.set(true);
                                return Ok(());
                            }
                        }
                    } else {
                        let mut updated = channel
                            .edit_channel()
                            .set_owner(*new_owner_id)
                            .build();
                        if let Err(error) = self.repository
                            .borrow_mut()
                            .put_channel_locally(&updated)
                        {
                            warn!("Failed to cache ownership for channel {channel_id}: {error}");
                            self.contact_sync_needed.set(true);
                        }
                        updated.invalidate_members();
                        channel = updated;
                    }
                }

                // Step 3: Notify listeners.
                self.listeners.on_channel_ownership_transferred(
                    channel,
                    old_owner_id,
                    *new_owner_id,
                );
            }
            notification::Body::ChannelSessionKeyRotate(encrypted_key) => {
                trace!("Channel {} session key rotated", channel_id);

                // Step 2: Decrypt and install the rotated session key.
                let conversation = self.conversation_or_create(&channel_id).await?;
                let key = {
                    let mut conversation = conversation.borrow_mut();
                    let context = self.ensure_session_context(&mut conversation)?;
                    context.decrypt(&notification.source(), encrypted_key)
                };
                let key = match key {
                    Ok(key) => key,
                    Err(error) => {
                        warn!("Failed to decrypt rotated session key for {channel_id}: {error}");
                        return Ok(());
                    }
                };
                if let Err(error) = CryptoIdentity::try_from(key.as_slice()) {
                    warn!("Invalid rotated session key for {channel_id}: {error}");
                    return Ok(());
                }
                let updated = channel
                    .edit_channel()
                    .set_session_key(Some(key))
                    .build();
                if let Err(error) = self.repository
                    .borrow_mut()
                    .put_channel_locally(&updated)
                {
                    warn!("Failed to cache rotated session for {channel_id}: {error}");
                    self.contact_sync_needed.set(true);
                }

                // Step 3: Notify listeners.
                self.listeners
                    .on_channel_session_key_rotated(updated);
            }
            notification::Body::ChannelInfoUpdate(changes) => {
                trace!("Channel {} info updated: {}", channel_id, changes);
                if changes.is_empty() {
                    warn!("Received an empty channel info update for {channel_id}, ignored");
                    return Ok(());
                }

                // Step 2: Patch and commit the channel metadata.
                let updated = channel
                    .edit_channel()
                    .patch(changes)
                    .build();
                if let Err(error) = self.repository
                    .borrow_mut()
                    .put_channel_locally(&updated)
                {
                    warn!("Failed to cache updated channel {channel_id}: {error}");
                    self.contact_sync_needed.set(true);
                    return Ok(());
                }

                // Step 3: Notify listeners.
                self.listeners.on_channel_updated(updated);
            }
            notification::Body::ChannelMembersRoleUpdate(update) => {
                trace!("Channel {} members role updated: {} - {:?}",
                    channel_id, update.role(), update.member_ids());

                // Step 2: Apply and reload the affected members.
                let members = match self.apply_channel_member_role(
                    &channel_id,
                    &mut channel,
                    update.member_ids(),
                    update.role(),
                ) {
                    Ok(members) => members,
                    Err(error) => {
                        warn!("Failed to apply role update for channel {channel_id}: {error}");
                        return Ok(());
                    }
                };

                // Step 3: Notify listeners.
                self.listeners
                    .on_channel_members_role_changed(channel, members);
            }
            notification::Body::ChannelMembersBan(ids) => {
                trace!("Channel {} members banned: {:?}", channel_id, ids);

                let members = match self.apply_channel_member_role(
                    &channel_id,
                    &mut channel,
                    ids.as_slice(),
                    Role::Banned,
                ) {
                    Ok(members) => members,
                    Err(error) => {
                        warn!("Failed to apply ban for channel {channel_id}: {error}");
                        return Ok(());
                    }
                };
                self.listeners
                    .on_channel_members_banned(channel, members);
            }
            notification::Body::ChannelMembersUnban(ids) => {
                trace!("Channel {} members unbanned: {:?}", channel_id, ids);

                let members = match self.apply_channel_member_role(
                    &channel_id,
                    &mut channel,
                    ids.as_slice(),
                    Role::Member,
                ) {
                    Ok(members) => members,
                    Err(error) => {
                        warn!("Failed to apply unban for channel {channel_id}: {error}");
                        return Ok(());
                    }
                };
                self.listeners
                    .on_channel_members_unbanned(channel, members);
            }
            notification::Body::ChannelMembersRemove(ids) => {
                trace!("Channel {} members removed: {:?}", channel_id, ids);

                // Step 2: Remove members from the local snapshot.
                let Some(mut channel) = self.get_channel(&channel_id) else {
                    warn!("Channel {channel_id} is missing while removing members, ignored");
                    return Ok(());
                };
                let removed = channel.remove_members(ids);
                if let Err(error) = self.put_channel(&channel) {
                    warn!("Failed to cache removed members for {channel_id}: {error}");
                    self.contact_sync_needed.set(true);
                }

                // Step 3: Notify listeners.
                self.listeners
                    .on_channel_members_removed(channel, removed);
            }
            notification::Body::ChannelMemberJoin(member) => {
                trace!("Channel {} member joined: {:?}", channel_id, member);

                // Step 2: Cache the new member.
                if let Err(error) = self.repository
                    .borrow_mut()
                    .put_channel_members(channel.id(), slice::from_ref(member))
                {
                    warn!("Failed to cache joined member for channel {channel_id}: {error}");
                    self.contact_sync_needed.set(true);
                    return Ok(());
                }
                channel.invalidate_members();

                // Step 3: Notify listeners.
                self.listeners.on_channel_member_joined(
                    channel,
                    Box::new(member.clone()),
                );
            }
            notification::Body::ChannelMemberLeave(id) => {
                trace!("Channel {} member left: {:?}", channel_id, id);

                // Step 2: Look up and remove the member locally.
                let lookup = self.repository
                    .borrow_mut()
                    .load_channel_member(&channel_id, id);
                let member = match lookup {
                    Ok(Some(member)) => {
                        if let Err(error) = self.repository
                            .borrow_mut()
                            .remove_channel_members(&channel_id, &[*member.id()])
                        {
                            warn!("Failed to remove member from channel {channel_id}: {error}");
                            self.contact_sync_needed.set(true);
                        }
                        member
                    }
                    Ok(None) => {
                        warn!("Member {id} is missing from channel {channel_id}, using fallback");
                        PhotonChannelMember::new(*id, Role::Member, 0)
                    }
                    Err(error) => {
                        warn!("Failed to load member {id} from channel {channel_id}: {error}");
                        PhotonChannelMember::new(*id, Role::Member, 0)
                    }
                };
                channel.invalidate_members();

                // Step 3: Notify listeners.
                self.listeners.on_channel_member_left(
                    channel,
                    Box::new(member),
                );
            }
            body => warn!("Unsupported channel notification: {body:?}"),
        }

        Ok(())
    }

    fn apply_channel_member_role(
        &self,
        channel_id: &Id,
        channel: &mut PhotonChannel,
        ids: &[Id],
        role: Role,
    ) -> Result<Vec<ChannelMember>> {
        self.repository
            .borrow_mut()
            .update_channel_members_role(channel_id, ids, role as i32)
            .map_err(|error| Error::database(
                format!("Persist channel member role error: {error}")))?;
        channel.invalidate_members();

        let members = self.repository
            .borrow_mut()
            .load_channel_members(channel_id, ids)
            .map_err(|error| Error::database(
                format!("Load channel members error: {error}")))?
            .into_iter()
            .map(|member| Box::new(member) as ChannelMember)
            .collect();
        Ok(members)
    }

    async fn remove_contacts_internal(&self, contact_ids: &[Id]) -> Result<()>{
        let mutation = ContactMutation::remove(
            self.contacts_revision.get(),
            contact_ids.to_vec()
        );
        let request = RPCRequest::contact_mutate(0, mutation);
        let result = self.send_rpccall(&Id::default(), request).await?;
        let response::Value::ContactMutate(revision) = result else {
            return Err(Error::encoding("RPC result is not contact mutate"));
        };

        self.repository.borrow_mut()
            .remove_contacts(revision, contact_ids)
            .map_err(|e| Error::database(
                format!("Removing contacts error: {e}"))
            )?;

        self.advance_contacts_revision(revision);
        Ok(())
    }

    /// Re-fetches a channel's info and members from the service, used to repair
    /// a channel snapshot that a notification found to be out of date (e.g. an
    /// ownership transfer referring to a member this device hasn't seen yet).
    pub(super) async fn refresh_channel(&self, channel: &PhotonChannel) -> Result<PhotonChannel> {
        let channel_id = *channel.id();
        let request = RPCRequest::get_channel_info(0);
        let result = self.send_rpccall(&channel_id, request).await?;
        let response::Value::ChannelInfo(ci) = result else {
            return Err(Error::encoding("RPC result is not channel info"));
        };

        let mut contact = channel.photon_contact();
        contact.set_name(ci.name().map(ToString::to_string));
        contact.set_updated_at(ci.updated_at());
        let mut updated = PhotonChannel::new(
            contact,
            *ci.owner_id(),
            ci.permission(),
            ci.notice().map(ToString::to_string),
            ci.announce(),
        );
        updated.set_channel_members(ci.members().to_vec())?;
        self.put_channel(&updated)?;
        Ok(updated)
    }

    /// Decodes a contact, keeping the session key and channel metadata that the
    /// opaque document carries for the contact kinds that have them.
    pub(super) fn decode_contact(&self, opaque: &OpaqueContact) -> Result<DecodedContact> {
        let (contact, plaintext) = opaque.decode(&self.user_identity)?;
        let channel = match contact.contact_type() {
            ContactType::Channel => {
                let info: ChannelContactInfo = serde_cbor::from_slice(&plaintext).map_err(|e| Error::encoding(format!("Malformed channel contact: {e}")))?;
                Some(PhotonChannel::new(
                    contact.clone(),
                    info.owner,
                    Permission::try_from(info.permission)?,
                    info.notice,
                    info.announced,
                ))
            }
            _ => None,
        };
        Ok(DecodedContact {
            contact,
            channel,
        })
    }

    async fn apply_contact_sync(&self, sync: &ContactSync) -> Result<()> {
        let revision = self.contacts_revision.get();
        if matches!(sync.kind(), SyncType::UpToDate) {
            if sync.revision() == revision {
                return Ok(());
            }
            self.contact_sync_needed.set(sync.revision() > revision);
            return Err(Error::invalid_state(
                "Contact sync revision does not match local state",
            ));
        }

        let previous = self
            .repository
            .borrow_mut()
            .load_contacts()
            .unwrap_or_default()
            .into_iter()
            .map(|contact| (*contact.id(), contact))
            .collect::<HashMap<_, _>>();
        let channels = self
            .repository
            .borrow_mut()
            .load_channels()
            .unwrap_or_default()
            .into_iter()
            .map(|channel| (*channel.id(), channel))
            .collect::<HashMap<_, _>>();
        let mut state = ContactState {
            contacts: previous.clone(),
            channels,
            revision,
            cleared: false,
        };
        match sync.kind() {
            SyncType::Snapshot => self.apply_snapshot(sync, &mut state)?,
            SyncType::Delta => self.apply_delta(sync, &mut state)?,
            SyncType::UpToDate => unreachable!("handled above"),
        }
        self.commit_contact_state(previous, state)
    }

    pub(super) fn apply_snapshot(&self, sync: &ContactSync, state: &mut ContactState) -> Result<()> {
        if sync.revision() < state.revision {
            return Err(Error::invalid_state("Invalid or outdated contact snapshot"));
        }
        state.contacts.clear();
        state.channels.clear();
        for opaque in sync.contacts() {
            if opaque.revision() > sync.revision() {
                return Err(Error::encoding(
                    "Contact revision exceeds snapshot revision",
                ));
            }
            let DecodedContact {
                contact,
                channel,
            } = match self.decode_contact(opaque) {
                Ok(contact) => contact,
                Err(error) => {
                    warn!("Skipping invalid contact {}: {error}", opaque.id());
                    continue;
                }
            };
            let id = *contact.id();
            if state.contacts.contains_key(&id) {
                return Err(Error::encoding("Snapshot contains duplicate contacts"));
            }
            if let Some(channel) = channel {
                state.channels.insert(id, channel);
            }
            state.contacts.insert(id, contact);
        }
        state.revision = sync.revision();
        Ok(())
    }

    pub(super) fn superseded_mutations(mutations: &[ContactMutation]) -> Vec<bool> {
        let mut superseded = vec![false; mutations.len()];
        let mut touched = HashSet::new();
        let mut cleared = false;
        for (index, mutation) in mutations.iter().enumerate().rev() {
            match mutation.data() {
                Some(MutationData::Add(opaque) | MutationData::Update(opaque)) => {
                    superseded[index] = cleared || !touched.insert(*opaque.id());
                }
                Some(MutationData::Remove(ids)) => touched.extend(ids.iter().copied()),
                None | Some(MutationData::Clear) => cleared = true,
            }
        }
        superseded
    }

    pub(super) fn apply_delta(&self, sync: &ContactSync, state: &mut ContactState) -> Result<()> {
        let original_revision = self.contacts_revision.get();
        let superseded = Self::superseded_mutations(sync.mutations());
        for (index, mutation) in sync.mutations().iter().enumerate() {
            if mutation.revision() < 0 {
                return Err(Error::encoding("Contact mutation revision is negative"));
            }
            if mutation.revision() < state.revision {
                continue;
            }
            if mutation.revision() > state.revision {
                self.contact_sync_needed.set(true);
                return Err(Error::invalid_state("Contact delta has a revision gap"));
            }
            let next = state
                .revision
                .checked_add(1)
                .ok_or_else(|| Error::encoding("Contact revision is exhausted"))?;

            match mutation.data() {
                Some(MutationData::Add(opaque) | MutationData::Update(opaque)) => {
                    if opaque.revision() != next {
                        return Err(Error::encoding(
                            "Contact mutation revision is inconsistent",
                        ));
                    }
                    if superseded[index] {
                        state.revision = next;
                        continue;
                    }
                    let DecodedContact {
                        contact,
                        channel,
                    } = match self.decode_contact(opaque) {
                        Ok(contact) => contact,
                        Err(error) => {
                            warn!("Skipping invalid contact {}: {error}", opaque.id());
                            state.revision = next;
                            continue;
                        }
                    };
                    let id = *contact.id();
                    state.channels.remove(&id);
                    if let Some(channel) = channel {
                        state.channels.insert(id, channel);
                    }
                    state.contacts.insert(id,contact);
                }
                Some(MutationData::Remove(ids)) => {
                    for id in ids {
                        state.contacts.remove(&id);
                        state.channels.remove(id);
                    }
                }
                None | Some(MutationData::Clear) => {
                    state.contacts.clear();
                    state.channels.clear();
                    state.cleared = true;
                }
            }
            state.revision = next;
        }
        if state.revision < sync.revision()
            || (state.revision > sync.revision() && state.revision > original_revision)
        {
            return Err(Error::encoding(
                "Contact delta final revision is inconsistent",
            ));
        }
        Ok(())
    }

    pub(super) fn commit_contact_state(
        &self,
        previous: HashMap<Id, PhotonContact>,
        state: ContactState,
    ) -> Result<()> {
        if self.contacts_revision.get() > state.revision {
            return Ok(());
        }
        let removed: Vec<_> = previous
            .keys()
            .filter(|id| !state.contacts.contains_key(id))
            .copied()
            .collect();
        let added: Vec<PhotonContact> = state
            .contacts
            .values()
            .filter(|contact| !previous.contains_key(contact.id()))
            .map(|contact| contact.clone())
            .collect();
        let updated: Vec<PhotonContact> = state
            .contacts
            .values()
            .filter(|contact| Self::contact_changed(previous.get(contact.id()), contact))
            .map(|contact| contact.clone())
            .collect();

        for id in &removed {
            let _ = self.repository.borrow_mut().remove_contact_locally(id);
        }
        for (id, contact) in &state.contacts {
            if let Some(channel) = state.channels.get(id) {
                let mut contact = channel.photon_contact();
                let session_key = channel.session_key().to_vec();
                contact.set_session_key(Some(session_key));
                let mut stored_channel = PhotonChannel::new(
                    contact,
                    *channel.owner(),
                    channel.permission(),
                    channel.notice().map(ToString::to_string),
                    channel.is_announced(),
                );
                // Contact-sync channel documents carry channel metadata but may not
                // carry the member list. Preserve the locally known members instead
                // of replacing them with an empty list.
                let members = if channel.photon_members().is_empty() {
                    self.repository
                        .borrow_mut()
                        .photon_channel_members(id)
                        .unwrap_or_default()
                } else {
                    channel.photon_members()
                };
                if !members.iter().any(|member| member.id() == channel.owner()) {
                    warn!("Skipping channel {id}: owner is not present in its member list");
                    continue;
                }
                stored_channel.set_channel_members(members)?;
                self.repository
                    .borrow_mut()
                    .put_channel(state.revision, &stored_channel)?;
                continue;
            }
            let photon = {
                let mut editor = contact.edit_contact();
                editor.set_revision(state.revision);
                editor.build()
            };
            let session_key = photon.session_key().map(|key| key.to_vec());
            self.repository.borrow_mut().put_contact(
                state.revision,
                &photon,
                session_key.as_deref(),
            )?;
        }

        *self.blocked_contacts.borrow_mut() = state
            .contacts
            .values()
            .filter(|contact| contact.is_blocked())
            .map(|contact| *contact.id())
            .collect();
        self.contacts_revision.set(state.revision);

        for id in &removed {
            self.repository.borrow_mut().remove_conversation_cache(id);
        }
        for id in added.iter().chain(updated.iter()).map(|contact| contact.id()) {
            self.repository.borrow_mut().refresh_conversation(id);
        }

        if state.cleared {
            self.listeners.on_contacts_cleared();
        } else if !removed.is_empty() {
            self.listeners.on_contacts_removed(removed);
        }
        for contact in added {
            self.listeners.on_contact_added(contact);
        }
        if !updated.is_empty() {
            self.listeners.on_contacts_updated(updated);
        }
        Ok(())
    }

    pub(super) fn contact_changed(old: Option<&PhotonContact>, new: &PhotonContact) -> bool {
        let Some(old) = old else {
            return false;
        };
        old.revision() != new.revision()
            || old.updated_i64() != new.updated_i64()
            || old.is_blocked() != new.is_blocked()
            || old.is_muted() != new.is_muted()
            || old.name() != new.name()
            || old.remark() != new.remark()
            || old.tags() != new.tags()
            || old.contact_type() != new.contact_type()
    }

    async fn process_incoming_handshake(&self, message: &PhotonMessage, from: &Id) {
        // Step 1: Decode the handshake payload.
        let handshake = match Handshake::parse(message.payload_as_bytes()) {
            Ok(handshake) => handshake,
            Err(error) => {
                warn!("Parsing handshake message from {from} failed: {error}");
                return;
            }
        };
        match handshake.body() {
            handshake::Body::FriendRequest(hello) => {
                trace!("Received a friend request from {from}");

                // Step 2: Validate the contact state for this sender.
                if let Some(contact) = self.get_contact(from).await {
                    if contact.is_blocked() {
                        warn!("Received friend request from blocked user {from}, ignored");
                        return;
                    }
                    if contact.contact_type() == ContactType::Friend {
                        warn!("Received friend request from existing friend {from}, ignored");
                        return;
                    }
                    if contact.contact_type() == ContactType::Channel {
                        warn!("Received friend request from channel {from}, ignored");
                        return;
                    }
                }

                // Step 3: Build the incoming friend request.
                let now = boson_api::as_ms!(SystemTime::now()) as i64;
                let request = PhotonFriendRequest::new(
                    *from,
                    *from,
                    hello.as_deref(),
                    handshake.timestamp(),
                    Some(now),
                );

                // Step 4: Commit the request locally before publishing the event.
                if let Err(error) = self.put_friend_request(&request) {
                    warn!("Failed to cache friend request from {from}: {error}");
                    return;
                }

                // Step 5: Notify listeners after the request was committed.
                self.listeners.on_friend_request(
                    *request.user_id(),
                    hello.clone(),
                );
            }
            handshake::Body::FriendRequestAccept(session_key) => {
                trace!("Received friend request acceptance from {from}");

                // Step 2: Load the matching pending request.
                let mut request = match self.repository
                    .borrow_mut()
                    .load_friend_request(from)
                {
                    Ok(Some(request)) => request,
                    Ok(None) => {
                        warn!("No matched pending friend request found from {from}, ignored");
                        return;
                    }
                    Err(error) => {
                        warn!("Failed to load friend request from {from}: {error}");
                        return;
                    }
                };

                // Step 3: Validate the request, key and contact state.
                if !request.is_outgoing() {
                    warn!("Received friend request acceptance from {from} without a matched outgoing request, ignored");
                    return;
                }
                if request.is_accepted() {
                    warn!("Received friend request acceptance from {from} for an already accepted request, ignored");
                    return;
                }
                if request.is_expired_on_accept(handshake.timestamp()) {
                    warn!("Received friend request acceptance from {from} for an expired request, ignored");
                    return;
                }
                if session_key.len() != signature::PrivateKey::BYTES {
                    warn!("Received friend request acceptance from {from} with invalid key length, ignored");
                    return;
                }

                let already_friend = if let Some(contact) = self.get_contact(from).await {
                    if contact.contact_type() == ContactType::Channel {
                        warn!("Received friend request acceptance from channel {from}, ignored");
                        return;
                    }
                    if contact.is_blocked() {
                        warn!("Received friend request acceptance from blocked user {from}, ignored");
                        return;
                    }
                    contact.contact_type() == ContactType::Friend
                } else {
                    false
                };

                // Step 4: If another device already synchronized the friend,
                // only update the request record.
                if already_friend {
                    request.accept(handshake.timestamp());
                    if let Err(error) = self.put_friend_request(&request) {
                        warn!("Failed to cache accepted friend request from {from}: {error}");
                        self.contact_sync_needed.set(true);
                    }
                    trace!("{from} is already a friend, only updating the request record");
                    return;
                }

                // Step 5: Prepare the encrypted session key before syncing the friend.
                let encrypted_session_key = match self.self_context
                    .borrow_mut()
                    .encrypt(&session_key)
                {
                    Ok(key) => key,
                    Err(error) => {
                        warn!("Failed to encrypt accepted friend session key for {from}: {error}");
                        self.contact_sync_needed.set(true);
                        return;
                    }
                };

                if let Err(error) = self
                    .add_friend_internal(*from, encrypted_session_key, None)
                    .await
                {
                    warn!("Failed to sync new friend {from} cross devices: {error}");
                    self.contact_sync_needed.set(true);
                } else {
                    trace!("Synced new friend {from} cross devices");
                }

                // Step 7: Commit the accepted request before notifying listeners.
                request.accept(handshake.timestamp());
                if let Err(error) = self.put_friend_request(&request) {
                    warn!("Failed to cache accepted friend request from {from}: {error}");
                    self.contact_sync_needed.set(true);
                }
                self.listeners.on_friend_request_accepted(*from);
            }
        }
    }

    async fn process_outgoing_handshake(&self, message: PhotonMessage, from: &Id) {
        // Step 1: Ignore handshakes echoed from this device.
        if message.is_originated(self.device_id()) {
            trace!(
                "The handshake message {} to {} is originated from self, ignored.",
                MessageHandler::id(&message),
                message.recipient()
            );
            return;
        }

        // Step 2: Decode the handshake payload.
        let handshake = match Handshake::parse(message.payload_as_bytes()) {
            Ok(handshake) => handshake,
            Err(error) => {
                warn!("Parsing outgoing handshake from {from} failed: {error}");
                return;
            }
        };

        match handshake.body() {
            handshake::Body::FriendRequest(hello) => {
                trace!(
                    "Friend request sent to {} from device: {}",
                    message.recipient(),
                    from
                );

                // Step 3: Cache the outgoing request. The originating device
                // already emitted the user-level event.
                let now = boson_api::as_ms!(SystemTime::now()) as i64;
                let request = PhotonFriendRequest::new(
                    *message.recipient(),
                    *self.user_identity.id(),
                    hello.as_deref(),
                    handshake.timestamp(),
                    Some(now),
                );
                if let Err(error) = self.put_friend_request(&request) {
                    warn!("Failed to cache outgoing friend request: {error}");
                }
            }
            handshake::Body::FriendRequestAccept(session_key) => {
                trace!(
                    "Acceptance for friend request from {} from device: {}",
                    message.recipient(),
                    from
                );

                // Step 3: Load the matching incoming request.
                let mut request = match self.repository
                    .borrow_mut()
                    .load_friend_request(&message.recipient())
                {
                    Ok(Some(request)) => request,
                    Ok(None) => {
                        warn!("No matched pending friend request found for {from}, ignored");
                        return;
                    }
                    Err(error) => {
                        warn!("Failed to load friend request from database: {error}");
                        return;
                    }
                };

                // Step 4: Validate the request and key state.
                if request.is_outgoing() {
                    warn!("Friend request from {from} is an outgoing request, ignored");
                    return;
                }
                if request.is_accepted() {
                    warn!("Friend request from {from} is already accepted, ignored");
                    return;
                }
                if session_key.len() != signature::PrivateKey::BYTES {
                    warn!("Outgoing friend request acceptance from {from} has invalid key length, ignored");
                    return;
                }

                // Step 5: Commit the accepted request locally. The friend contact
                // itself is synchronized by ContactSync.
                request.accept(handshake.timestamp());
                if let Err(error) = self.put_friend_request(&request) {
                    warn!("Failed to cache accepted outgoing friend request: {error}");
                }
            }
        }
    }

    async fn process_incoming_content_message(
        &self,
        mut message: PhotonMessage,
        from: &Id,
    ) -> Result<()> {
        if from == self.user_id() {
            return Err(Error::invalid_state("Received a message from self"));
        }

        let content = match PhotonContent::parse(message.payload_as_bytes()) {
            Ok(content) => content,
            Err(error) => {
                warn!("Malformed incoming content: {error}");
                return Err(error);
            }
        };
        message.set_content(content);
        message.set_from(*from);

        if let Err(error) = self.repository.borrow_mut().put_message(&mut message) {
            error!(
                "Failed to persist incoming message {}: {error}",
                MessageHandler::id(&message)
            );
        }

        let Some(conversation_id) = message.conversation_id().copied() else {
            return Err(Error::invalid_state("Conversation ID is missing"));
        };

        match self.conversation_or_create(&conversation_id).await {
            Ok(conversation) => {
                if let Err(error) = conversation.borrow_mut().update(message.clone()) {
                    warn!("Failed to update conversation {conversation_id}: {error}");
                }
            }
            Err(error) => {
                warn!("Failed to get or create conversation {conversation_id}: {error}");
            }
        }

        self.listeners.on_message(message);
        Ok(())
    }

    fn process_outgoing_content_message(&self, mut message: PhotonMessage, from: Id) {
        let contact_id = message.conversation_id().copied().unwrap_or(*message.recipient());

        let content = match PhotonContent::parse(message.payload_as_bytes()) {
            Ok(content) => content,
            Err(error) => {
                warn!("Malformed outgoing content: {error}");
                return;
            }
        };
        message.content = Some(content);
        message.set_from(from);
        message.set_sent(boson_api::as_ms!(SystemTime::now()) as i64);

        if message.is_originated(self.device_id()) {
            trace!(
                "Message {} sent to {} originated from this device",
                MessageHandler::id(&message),
                contact_id
            );
            self.listeners.on_sent(message);
            return;
        }

        trace!(
            "Message {} sent to {} originated from another device",
            MessageHandler::id(&message),
            contact_id
        );
        if let Err(error) = self.repository.borrow_mut().put_message(&mut message) {
            warn!("Failed to persist outgoing message: {error}");
        }
        self.listeners.on_sent(message);
    }

    /// Asks the service for everything that changed since our revision.
    pub(super) async fn sync_contacts(&self) -> Result<()> {
        // 1. Validate: nothing to check, the sync starts from our revision.
        let revision = self.contacts_revision.get();
        debug!("Starting contact sync from revision {}", revision);

        // 2. Build the request. A fresh device asks for a snapshot rather than
        // replaying the full contact history.
        let requested = if revision == 0 { i32::MAX } else { revision };
        let request = RPCRequest::contact_sync(0, requested);

        // 3. Send it to the home peer and 4. decode the delta it reports.
        let result = self.send_rpccall(self.peer_id(), request).await?;
        let response::Value::ContactSync(sync) = result else {
            let error = Error::encoding("Unexpected response type for contact sync request");
            error!("{error}");
            return Err(error);
        };

        // 5. Apply the delta to the local state.
        self.apply_contact_sync(&sync).await?;
        debug!("Contact sync completed successfully");
        Ok(())
    }
}
