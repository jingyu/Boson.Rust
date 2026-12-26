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
    cell::Cell,
    path::Path,
    sync::Arc,
    sync::atomic::{AtomicBool,Ordering},
    time::SystemTime,
};

use boson_api::{
    Id,
    logger, signature
};

use crate::{
    channel::{Channel, Permission,Role},
    contact::Contact,
    InviteTicket,
    message::{ Message, MessageBuilder},
    options::Options,
    session_info::SessionInfo,
    MessagingClient,
    FriendRequest,
    Conversation,
    Error,
    Result,
};

use crate::client_listeners::ClientListeners;
use crate::internal::{
    ClientMessageBuilder,
    verticle::{
        self,
        VerticleClient,
        VerticleOptions,
    },
    PhotonContact,
};

pub struct Client {
    options: Arc<Options>,

    running: AtomicBool,
    connected: Arc<AtomicBool>,
    ready: Arc<AtomicBool>,

    listeners: Arc<ClientListeners>,

    verticle: Cell<Option<VerticleClient>>,
    lifecycle: tokio::sync::Mutex<()>,
}

// ---------------------------------------------------------------------------
// Construction & accessors
// ---------------------------------------------------------------------------

impl Client {
    pub fn new(options: Options) -> Self {
        Self::setup_logging(&options);

        let connected = Arc::new(AtomicBool::new(false));
        let ready = Arc::new(AtomicBool::new(false));
        let listeners = Arc::new(ClientListeners::new(
            options.connection_listener(),
            options.message_listener(),
            options.channel_listener(),
            options.contact_listener(),
            options.session_listener(),
            options.friend_request_listener(),
            connected.clone(),
            ready.clone(),
        ));

        Self {
            options: Arc::new(options),
            running: AtomicBool::new(false),
            connected,
            ready,
            listeners,
            verticle: Cell::new(None),
            lifecycle: tokio::sync::Mutex::new(()),
        }
    }

    /// Installs the process-wide logger, but only if nobody else has yet.
    fn setup_logging(options: &Options) {
        if log::max_level() != log::LevelFilter::Off {
            return;
        }
        logger::setup(options.log_level(), options.log_file());
        if options.log_console() {
            logger::enable_console_output();
        } else {
            logger::disable_console_output();
        }
    }

    /// The options this client was built from.
    pub fn options(&self) -> &Options {
        &self.options
    }

    /// The user this client authenticates as.
    pub fn user_id(&self) -> &Id {
        self.options.user_id()
    }

    /// The device this client runs on.
    pub fn device_id(&self) -> &Id {
        self.options.device_id()
    }

    /// The messaging service peer.
    pub fn peer_id(&self) -> &Id {
        self.options.peer_id()
    }

    /// The messaging service endpoint.
    pub fn peer_endpoint(&self) -> &url::Url {
        self.options.peer_endpoint()
    }

    /// Directory holding this client's local state.
    pub fn data_dir(&self) -> &Path {
        self.options.data_dir()
    }
}

// ---------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------
impl Client {
    pub async fn start(&self) -> Result<()> {
        let _lifecycle = self.lifecycle.lock().await;
        if self.is_running() {
            return Ok(());
        }

        let mut verticle = match verticle::deploy(self.verticle_options()).await {
            Ok(verticle) => verticle,
            Err(error) => {
                self.reset_state();
                return Err(error);
            }
        };

        if let Err(error) = verticle.start().await {
            // The thread is already up; do not let it outlive a client that
            // never started.
            if let Err(stop_error) = verticle.stop().await {
                log::error!("Stopping messaging verticle failed: {stop_error}");
            }
            self.reset_state();
            return Err(error);
        }

        self.verticle.set(Some(verticle));
        self.running.store(true, Ordering::Release);
        Ok(())
    }

    pub async fn stop(&self) -> Result<()> {
        let _lifecycle = self.lifecycle.lock().await;
        let result = match self.take_verticle() {
            Some(mut verticle) => verticle.stop().await,
            _ => Ok(()),
        };
        self.reset_state();
        result
    }

    /// Whether the verticle thread is deployed.
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    /// Whether the transport completed the MQTT handshake.
    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Acquire)
    }

    /// Whether topics are subscribed and application traffic may flow.
    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }
}

// ---------------------------------------------------------------------------
// Conversations
// ---------------------------------------------------------------------------
#[cfg_attr(doc, doc = "Conversations API")]
impl Client {
    pub async fn conversation(&self, id: &Id) -> Result<Option<Conversation>> {
        Ok(self.verticle_client()?
            .get_conversation(*id)
            .await?
            .into_iter()
            .next()
            .map(Into::into)
        )
    }

    pub async fn conversations(&self) -> Result<Vec<Conversation>> {
        Ok(self.verticle_client()?
            .get_conversation_list()
            .await?
            .into_iter().map(Into::into).collect())
    }

    pub async fn remove_conversation(&self, id: &Id) -> Result<()> {
        self.verticle_client()?
            .remove_conversation(*id)
            .await
    }

    pub async fn remove_conversations(&self, ids: &[Id]) -> Result<()> {
        self.verticle_client()?
            .remove_conversation_list(ids.to_vec())
            .await
    }
}

// ---------------------------------------------------------------------------
// Messages
// ---------------------------------------------------------------------------

impl Client {
    /// Reads a page of history up to the inclusive `until` timestamp.
    pub async fn get_messages_until(
        &self,
        conversation_id: Id,
        until: Option<SystemTime>,
        limit: i32,
        offset: usize,
    ) -> Result<Vec<Message>> {
        self.verticle_client()?
            .get_messages_until(conversation_id, until, limit, offset)
            .await
    }

    /// Reads every message with a timestamp in `begin..end`.
    pub async fn get_messages_in_range(
        &self,
        conversation_id: Id,
        begin: SystemTime,
        end: SystemTime,
    ) -> Result<Vec<Message>> {
        self.verticle_client()?
            .get_messages_in_range(conversation_id, begin, end)
            .await
    }

    /// Removes several messages by id in one round trip.
    pub async fn remove_messages(&self, message_ids: &[i64]) -> Result<()> {
        self.verticle_client()?
            .remove_messages(message_ids.to_vec())
            .await
    }

    /// Clears the whole history of a conversation.
    pub async fn remove_messages_by_conversation(&self, conversation_id: &Id) -> Result<()> {
        self.verticle_client()?
            .remove_messages_by_conversation(*conversation_id)
            .await
    }

    /// Starts composing an outgoing message.
    ///
    /// The builder captures the verticle sender as it is created, so a builder
    /// obtained while the client is stopped can never be sent later.
    pub fn message(&self, recipient: Option<Id>) -> MessageBuilder {
        let sender = self.verticle_ref().map(|verticle| verticle.sender());
        Box::new(ClientMessageBuilder::new(
            recipient,
            sender,
            self.listeners.message.clone(),
        ))
    }
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

impl Client {
    /// Lists the sessions currently authorised for this user.
    pub async fn sessions(&self) -> Result<Vec<SessionInfo>> {
        self.verticle_client()?.get_sessions().await
    }

    /// Revokes another device's session.
    ///
    /// Revoking your own session is rejected: that is what [`Client::stop`] is
    /// for.
    pub async fn revoke_session(&self, device_id: &Id) -> Result<()> {
        if device_id == self.device_id() {
            return Err(Error::invalid_input("Cannot revoke the current session"));
        }
        self.verticle_client()?
            .revoke_session(*device_id)
            .await
    }
}

// ---------------------------------------------------------------------------
// Friend requests
// ---------------------------------------------------------------------------

impl Client {
    /// Sends a friend request with an optional greeting.
    pub async fn friend_request(
        &self,
        user_id: Id,
        hello: Option<impl Into<String>>,
    ) -> Result<()> {
        if &user_id == self.user_id() {
            return Err(Error::invalid_input("Cannot send friend request to yourself"));
        }

        self.verticle_client()?
            .friend_request(user_id, hello.map(Into::into))
            .await
    }

    /// Accepts a pending friend request.
    pub async fn accept_friend_request(&self, user_id: Id) -> Result<()> {
        if &user_id == self.user_id() {
            return Err(Error::invalid_input(
                "Cannot accept friend request from yourself",
            ));
        }
        self.verticle_client()?
            .friend_accept(user_id)
            .await
    }

    /// Looks up a single pending friend request.
    pub async fn get_friend_request(&self, user_id: Id) -> Result<Option<FriendRequest>> {
        self.verticle_client()?
            .get_friend_request(user_id)
            .await
            .map(|v| v.map(Into::into))
    }

    /// Lists every pending friend request.
    pub async fn get_friend_requests(&self) -> Result<Vec<FriendRequest>> {
        self.verticle_client()?
            .get_friend_requests()
            .await
            .map(|v| v.into_iter().map(Into::into).collect())
    }

    /// Dismisses a pending friend request without accepting it.
    pub async fn remove_friend_request(&self, user_id: Id) -> Result<()> {
        self.verticle_client()?
            .remove_friend_request(user_id)
            .await
    }

    /// Dismisses several pending friend requests in one round trip.
    pub async fn remove_friend_requests(&self, user_ids: &[Id]) -> Result<()> {
        if user_ids.is_empty() {
            return Ok(());
        }
        self.verticle_client()?
            .remove_friend_requests(user_ids.to_vec())
            .await
    }

    /// Dismisses every pending friend request.
    pub async fn clear_friend_requests(&self) -> Result<()> {
        self.verticle_client()?
            .clear_friend_requests()
            .await
    }

    /// Registers an existing friend together with their session key.
    pub async fn add_friend(
        &self,
        user_id: Id,
        session_key: impl Into<signature::KeyPair>,
        remark: Option<impl Into<String>>,
    ) -> Result<()> {
        let key = session_key.into().private_key().as_ref().to_vec();
        self.verticle_client()?
            .add_friend(user_id, key, remark.map(Into::into))
            .await
    }

    /// Blocks a user, which also stops them from messaging you.
    pub async fn block_user(&self, user_id: Id) -> Result<Contact> {
        self.verticle_client()?
            .block_user(user_id)
            .await
            .map(Into::into)
    }
}

// ---------------------------------------------------------------------------
// Contacts
// ---------------------------------------------------------------------------

impl Client {
    /// Looks up a single contact.
    pub async fn contact(&self, id: &Id) -> Result<Option<Contact>> {
        self.verticle_client()?
            .get_contact(id)
            .await
            .map(|v| v.map(Into::into))
    }

    /// Lists every known contact.
    pub async fn contacts(&self) -> Result<Vec<Contact>> {
        self.verticle_client()?
            .get_contacts()
            .await
            .map(|v| v.into_iter().map(Into::into).collect())
    }

    /// Overwrites a contact's locally stored metadata.
    pub async fn update_contact(&self, contact: Contact) -> Result<()> {
        self.verticle_client()?
            .update_contact(PhotonContact::from(contact))
            .await
    }

    /// Removes a single contact; sugar for a one-element [`Client::remove_contacts`].
    pub async fn remove_contact(&self, id: &Id) -> Result<()> {
        self.remove_contacts(&[*id]).await
    }

    /// Removes several contacts in one round trip.
    pub async fn remove_contacts(&self, ids: &[Id]) -> Result<()> {
        if ids.is_empty() {
            return Err(Error::invalid_input("No contact IDs specified"));
        }
        self.verticle_client()?
            .remove_contacts(ids.to_vec())
            .await
    }

    /// Removes every contact.
    pub async fn clear_contacts(&self) -> Result<()> {
        self.verticle_client()?
            .clear_contacts()
            .await
    }
}

// ---------------------------------------------------------------------------
// Channels
// ---------------------------------------------------------------------------

impl Client {
    pub async fn create_channel(
        &self,
        permission: Permission,
        name: impl Into<String>,
        notice: Option<impl Into<String>>,
        announce: bool,
    ) -> Result<Channel> {
        let name = name.into().trim().to_string();
        if name.is_empty() {
            return Err(Error::invalid_input("Channel name is required"));
        }

        self.verticle_client()?
            .create_channel(permission, name, notice.map(Into::into), announce)
            .await
    }

    /// Removes a channel (owner only).
    pub async fn remove_channel(&self, channel_id: &Id) -> Result<()> {
        self.verticle_client()?.remove_channel(*channel_id).await
    }

    /// Joins a channel using an invite ticket.
    pub async fn join_channel(&self, ticket: InviteTicket) -> Result<Channel> {
        if !ticket.is_genuine()
            || ticket.is_expired()
            || ticket.invitee().is_some_and(|id| id != self.user_id())
        {
            return Err(Error::invalid_input(
                "Invalid, expired or incorrectly addressed channel ticket",
            ));
        }

        self.verticle_client()?.join_channel(ticket).await
    }

    /// Leaves a channel.
    pub async fn leave_channel(&self, channel_id: &Id) -> Result<()> {
        self.verticle_client()?.leave_channel(*channel_id).await
    }

    /// Creates an invite ticket for a channel.
    pub async fn create_invite_ticket(
        &self,
        channel_id: &Id,
        invitee: Option<Id>,
    ) -> Result<InviteTicket> {
        self.verticle_client()?
            .create_invite_ticket(*channel_id, invitee)
            .await
    }

    /// Transfers channel ownership to another user.
    pub async fn transfer_channel_ownership(&self, channel_id: &Id, new_owner: Id) -> Result<()> {
        self.verticle_client()?
            .transfer_channel_ownership(*channel_id, new_owner)
            .await
    }

    /// Rotates the channel session key.
    pub async fn rotate_channel_session_key(&self, channel_id: &Id) -> Result<()> {
        self.verticle_client()?
            .rotate_channel_session_key(*channel_id, None)
            .await
    }

    /// Updates channel metadata.
    pub async fn update_channel_info(&self, channel: &Channel) -> Result<()> {
        self.verticle_client()?
            .update_channel_info(channel.into())
            .await
    }

    /// Updates the roles of a set of channel members.
    ///
    /// The role is accepted by name so callers can pass a value read from
    /// config or a UI without depending on [`Role`] itself.
    pub async fn set_channel_members_role(
        &self,
        channel_id: &Id,
        members: &[Id],
        role: Role,
    ) -> Result<()> {
        check_members(members)?;
        check_role(role)?;

        self.verticle_client()?
            .set_channel_members_role(*channel_id, members.to_vec(), role)
            .await
    }

    /// Bans a set of channel members.
    pub async fn ban_channel_members(&self, channel_id: &Id, members: &[Id]) -> Result<()> {
        check_members(members)?;
        self.verticle_client()?
            .ban_channel_members(*channel_id, members.to_vec())
            .await
    }

    /// Unbans a set of channel members.
    pub async fn unban_channel_members(&self, channel_id: &Id, members: &[Id]) -> Result<()> {
        check_members(members)?;
        self.verticle_client()?
            .unban_channel_members(*channel_id, members.to_vec())
            .await
    }

    /// Removes a set of channel members.
    pub async fn remove_channel_members(&self, channel_id: &Id, members: &[Id]) -> Result<()> {
        check_members(members)?;
        self.verticle_client()?
            .remove_channel_members(*channel_id, members.to_vec())
            .await
    }
}

// ---------------------------------------------------------------------------
// Internals
// ---------------------------------------------------------------------------

impl Client {
    fn verticle_client(&self) -> Result<&VerticleClient> {
        if !self.is_connected() {
            return Err(Error::invalid_state("Messaging client is not connected"));
        }
        self.verticle_ref()
            .ok_or_else(|| Error::invalid_state("Messaging verticle is not deployed"))
    }

    #[allow(unsafe_code)]
    fn verticle_ref(&self) -> Option<&VerticleClient> {
        // SAFETY: `Client` is `!Sync` because of `Cell`, and the slot is only
        // replaced by `start`/`stop`, which are serialized by `lifecycle`.
        unsafe { (*self.verticle.as_ptr()).as_ref() }
    }

    fn take_verticle(&self) -> Option<VerticleClient> {
        self.verticle.take()
    }

    fn reset_state(&self) {
        self.running.store(false, Ordering::Release);
        self.connected.store(false, Ordering::Release);
        self.ready.store(false, Ordering::Release);
    }

    fn verticle_options(&self) -> VerticleOptions {
        VerticleOptions {
            options: self.options.clone(),
            listeners: self.listeners.clone(),
        }
    }
}

// ---------------------------------------------------------------------------
// Trait delegation
// ---------------------------------------------------------------------------
impl MessagingClient for Client {
    fn user_id(&self) -> &Id {
        self.user_id()
    }

    fn device_id(&self) -> &Id {
        self.device_id()
    }

    fn peer_id(&self) -> &Id {
        self.peer_id()
    }

    fn peer_endpoint(&self) -> &str {
        self.options.peer_endpoint().as_str()
    }

    fn data_dir(&self) -> &Path {
        self.options.data_dir()
    }

    async fn start(&self) -> Result<()> {
        self.start().await
    }

    async fn stop(&self) -> Result<()> {
        self.stop().await
    }

    fn is_running(&self) -> bool {
        self.is_running()
    }

    fn is_connected(&self) -> bool {
        self.is_connected()
    }

    fn is_ready(&self) -> bool {
        self.is_ready()
    }

    fn message(&self, recipient: Option<Id>) -> MessageBuilder {
        self.message(recipient)
    }

    async fn conversation(&self, id: &Id) -> Result<Option<Conversation>> {
        self.conversation(id).await
    }

    async fn conversations(&self) -> Result<Vec<Conversation>> {
        self.conversations().await
    }

    async fn remove_conversation(&self, id: &Id) -> Result<()> {
        self.remove_conversation(id).await
    }

    async fn remove_conversations(&self, ids: &[Id]) -> Result<()> {
        self.remove_conversations(ids).await
    }

    async fn get_messages_until(
        &self,
        conversation_id: Id,
        until: Option<SystemTime>,
        limit: i32,
        offset: usize,
    ) -> Result<Vec<Message>> {
        self.get_messages_until(conversation_id, until, limit, offset)
            .await
    }

    async fn get_messages_in_range(
        &self,
        conversation_id: Id,
        begin: SystemTime,
        end: SystemTime,
    ) -> Result<Vec<Message>> {
        self.get_messages_in_range(conversation_id, begin, end)
            .await
    }

    async fn remove_message(&self, message_id: i64) -> Result<()> {
        self.remove_messages(&[message_id]).await
    }

    async fn remove_messages(&self, message_ids: &[i64]) -> Result<()> {
        self.remove_messages(message_ids).await
    }

    async fn remove_messages_by_conversation(&self, conversation_id: &Id) -> Result<()> {
        self.remove_messages_by_conversation(conversation_id).await
    }

    async fn sessions(&self) -> Result<Vec<SessionInfo>> {
        self.sessions().await
    }

    async fn revoke_session(&self, device_id: &Id) -> Result<()> {
        self.revoke_session(device_id).await
    }

    async fn friend_request(&self, userid: &Id, hello: Option<String>) -> Result<()> {
        self.friend_request(*userid, hello).await
    }

    async fn accept_friend_request(&self, userid: &Id) -> Result<()> {
        self.accept_friend_request(*userid).await
    }

    async fn get_friend_request(&self, user_id: &Id) -> Result<Option<FriendRequest>> {
        self.get_friend_request(*user_id).await
    }

    async fn get_friend_requests(&self) -> Result<Vec<FriendRequest>> {
        self.get_friend_requests().await
    }

    async fn remove_friend_request(&self, user_id: &Id) -> Result<()> {
        self.remove_friend_request(*user_id).await
    }

    async fn remove_friend_requests(&self, user_ids: &[Id]) -> Result<()> {
        self.remove_friend_requests(user_ids).await
    }

    async fn clear_friend_requests(&self) -> Result<()> {
        self.clear_friend_requests().await
    }

    async fn add_friend(
        &self,
        userid: &Id,
        session_key: signature::KeyPair,
        remark: Option<String>,
    ) -> Result<()> {
        self.add_friend(*userid, session_key, remark).await
    }

    async fn block_user(&self, userid: &Id) -> Result<Contact> {
        self.block_user(*userid).await
    }

    async fn create_channel(
        &self,
        perms: Permission,
        name: String,
        notice: Option<String>,
        announce: bool,
    ) -> Result<Channel> {
        self.create_channel(perms, name, notice, announce).await
    }

    async fn remove_channel(&self, channel_id: &Id) -> Result<()> {
        self.remove_channel(channel_id).await
    }

    async fn join_channel(&self, ticket: InviteTicket) -> Result<Channel> {
        self.join_channel(ticket).await
    }

    async fn leave_channel(&self, channel_id: &Id) -> Result<()> {
        self.leave_channel(channel_id).await
    }

    async fn create_invite_ticket(
        &self, channel_id: &Id, invitee: Option<Id>,
    ) -> Result<InviteTicket> {
        self.create_invite_ticket(channel_id, invitee).await
    }

    async fn transfer_channel_ownership(
        &self, channel_id: &Id, new_owner: Id
    ) -> Result<()> {
        self.transfer_channel_ownership(channel_id, new_owner).await
    }

    async fn rotate_channel_session_key(&self, channel_id: &Id) -> Result<()> {
        self.rotate_channel_session_key(channel_id).await
    }

    async fn update_channel_info(&self, channel: &Channel) -> Result<()> {
        self.update_channel_info(channel).await
    }

    async fn set_channel_members_role(
        &self, channel_id: &Id, members: &[Id], role: Role,
    ) -> Result<()> {
        self.set_channel_members_role(channel_id, members, role)
            .await
    }

    async fn ban_channel_members(&self, channel_id: &Id, members: &[Id]) -> Result<()> {
        self.ban_channel_members(channel_id, members).await
    }

    async fn unban_channel_members(&self, channel_id: &Id, members: &[Id]) -> Result<()> {
        self.unban_channel_members(channel_id, members).await
    }

    async fn remove_channel_members(&self, channel_id: &Id, members: &[Id]) -> Result<()> {
        self.remove_channel_members(channel_id, members).await
    }

    async fn contact(&self, id: &Id) -> Result<Option<Contact>> {
        self.contact(id).await
    }

    async fn contacts(&self) -> Result<Vec<Contact>> {
        self.contacts().await
    }

    async fn update_contact(&self, contact: Contact) -> Result<()> {
        self.update_contact(contact).await
    }

    async fn remove_contact(&self, id: &Id) -> Result<()> {
        self.remove_contact(id).await
    }

    async fn remove_contacts(&self, ids: &[Id]) -> Result<()> {
        self.remove_contacts(ids).await
    }

    async fn clear_contacts(&self) -> Result<()> {
        self.clear_contacts().await
    }
}

// Helper functions
fn check_members(members: &[Id]) -> Result<()> {
    if members.is_empty() {
        return Err(Error::invalid_input("No members specified"));
    }
    Ok(())
}

fn check_role(role: Role) -> Result<()> {
    if role == Role::Owner || role == Role::Banned {
        return Err(Error::invalid_input(
            "Owner and Banned roles cannot be assigned with this operation",
        ));
    }
    Ok(())
}
