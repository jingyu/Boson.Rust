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
    path::Path,
    future::Future,
    time::SystemTime,
};

use boson_api::{
    Id,
    signature,
};
use crate::{
    channel::{Channel, Permission, Role},
    Contact,
    SessionInfo,
    FriendRequest,
    InviteTicket,
    Message,
    MessageBuilder,
    Conversation,
    Result,
};

/// Default maximum number of messages returned by a range query.
pub const DEFAULT_MESSAGES_LIMIT: usize = 100;

/// The primary interface for the Boson Messaging Client.
pub trait MessagingClient {
    /// Retrieves the identifier of the local user.
    fn user_id(&self) -> &Id;

    /// Retrieves the identifier of the current device.
    fn device_id(&self) -> &Id;

    /// Retrieves the identifier of the messaging service peer.
    fn peer_id(&self) -> &Id;

    /// Retrieves the endpoint of the messaging service.
    fn peer_endpoint(&self) -> &str;

    /// Retrieves the data directory used by the client.
    fn data_dir(&self) -> &Path;

    // -----------------------------------------------------------------
    // Start and stop, status check
    // -----------------------------------------------------------------

    /// Starts the messaging client, initiating the connection and synchronization process.
    fn start(&self) -> impl Future<Output = Result<()>>;

    /// Stops the messaging client and releases all associated resources.
    fn stop(&self) -> impl Future<Output = Result<()>>;

    /// Checks if the messaging client is currently running.
    fn is_running(&self) -> bool;

    /// Checks if the messaging client is currently connected to the messaging service.
    fn is_connected(&self) -> bool;

    /// Checks if the messaging client is ready to send and receive messages.
    fn is_ready(&self) -> bool;

    // -----------------------------------------------------------------
    // Message and conversation APIs
    // -----------------------------------------------------------------

    /// Creates a message builder addressed to `recipient` (or broadcast if `None`).
    fn message(
        &self,
        recipient: Option<Id>
    ) -> MessageBuilder;

    /// Retrieves a specific conversation by its identifier.
    fn conversation(&self, id: &Id) -> impl Future<Output = Result<Option<Conversation>>>;

    /// Retrieves all conversations for the local user.
    fn conversations(&self) -> impl Future<Output = Result<Vec<Conversation>>>;

    /// Removes a conversation and all its associated messages.
    fn remove_conversation(&self, id: &Id) -> impl Future<Output = Result<()>>;

    /// Removes multiple conversations and all their associated messages.
    fn remove_conversations(&self, ids: &[Id]) -> impl Future<Output = Result<()>>;

    /// Retrieves a list of messages up to the inclusive `until` timestamp.
    fn get_messages_until(
        &self,
        conversation_id: Id,
        until: Option<SystemTime>,
        limit: i32,
        offset: usize,
    ) -> impl Future<Output = Result<Vec<Message>>>;

    /// Retrieves messages with a timestamp in `begin..end`.
    fn get_messages_in_range(
        &self,
        conversation_id: Id,
        begin: SystemTime,
        end: SystemTime,
    ) -> impl Future<Output = Result<Vec<Message>>>;

    /// Removes a specific message by its internal identifier.
    fn remove_message(
        &self,
        message_id: i64
    ) -> impl Future<Output = Result<()>>;

    /// Removes multiple messages by their internal identifiers.
    fn remove_messages(
        &self,
        message_ids: &[i64]
    ) -> impl Future<Output = Result<()>>;

    /// Deletes all messages within a conversation.
    fn remove_messages_by_conversation(
        &self,
        conversation_id: &Id
    ) -> impl Future<Output = Result<()>>;

    // -----------------------------------------------------------------
    // Sessions APIs
    // -----------------------------------------------------------------

    /// Lists all known device sessions for the authenticated user.
    fn sessions(&self) -> impl Future<Output = Result<Vec<SessionInfo>>>;

    /// Revokes (logs out) the session identified by `device_id`.
    fn revoke_session(&self, device_id: &Id) -> impl Future<Output = Result<()>>;

    // -----------------------------------------------------------------
    // Friends
    // -----------------------------------------------------------------

    /// Sends a friend request to `user_id` with an optional greeting.
    fn friend_request(
        &self,
        user_id: &Id,
        hello: Option<String>
    ) -> impl Future<Output = Result<()>>;

    /// Accepts an incoming friend request from `user_id`.
    fn accept_friend_request(
        &self,
        user_id: &Id
    ) -> impl Future<Output = Result<()>>;

    /// Retrieves a specific friend request by the initiator's `Id`.
    fn get_friend_request(
        &self,
        user_id: &Id,
    ) -> impl Future<Output = Result<Option<FriendRequest>>>;

    /// Retrieves all pending / received friend requests.
    fn get_friend_requests(
        &self
    ) -> impl Future<Output = Result<Vec<FriendRequest>>>;

    /// Removes a friend request by user `Id`.
    fn remove_friend_request(
        &self,
        user_id: &Id
    ) -> impl Future<Output = Result<()>>;

    /// Removes multiple friend requests.
    fn remove_friend_requests(
        &self,
        user_ids: &[Id]
    ) -> impl Future<Output = Result<()>>;

    /// Clears all friend requests.
    fn clear_friend_requests(
        &self
    ) -> impl Future<Output = Result<()>>;

    /// Adds a contact as a friend once a shared session key has been established.
    fn add_friend(
        &self,
        user_id: &Id,
        session_key: signature::KeyPair,
        remark: Option<String>,
    ) -> impl Future<Output = Result<()>>;

    fn block_user(
        &self,
        user_id: &Id
    ) -> impl Future<Output = Result<Contact>>;

    // -----------------------------------------------------------------
    // Channels
    // -----------------------------------------------------------------

    /// Creates a new channel.
    fn create_channel(
        &self,
        permission: Permission,
        name: String,
        notice: Option<String>,
        announce: bool,
    ) -> impl Future<Output = Result<Channel>>;

    /// Removes a channel (owner only).
    fn remove_channel(
        &self,
        channel_id: &Id
    ) -> impl Future<Output = Result<()>>;

    /// Joins a channel using an invite ticket.
    fn join_channel(
        &self,
        ticket: InviteTicket
    ) -> impl Future<Output = Result<Channel>>;

    /// Leaves a channel.
    fn leave_channel(
        &self,
        channel_id: &Id
    ) -> impl Future<Output = Result<()>>;

    /// Creates an invite ticket for a channel.
    fn create_invite_ticket(
        &self,
        channel_id: &Id,
        invitee: Option<Id>,
    ) -> impl Future<Output = Result<InviteTicket>>;

    /// Transfers channel ownership to another user.
    fn transfer_channel_ownership(
        &self,
        channel_id: &Id,
        new_owner: Id,
    ) -> impl Future<Output = Result<()>>;

    /// Rotates the channel session key.
    fn rotate_channel_session_key(
        &self,
        channel_id: &Id
    ) -> impl Future<Output = Result<()>>;

    /// Updates channel metadata.
    fn update_channel_info(
        &self,
        channel: &Channel
    ) -> impl Future<Output = Result<()>>;

    /// Updates the roles of a set of channel members.
    fn set_channel_members_role(
        &self,
        channel_id: &Id,
        members: &[Id],
        role: Role,
    ) -> impl Future<Output = Result<()>>;

    /// Bans a set of channel members.
    fn ban_channel_members(
        &self,
        channel_id: &Id,
        members: &[Id]
    ) -> impl Future<Output = Result<()>>;

    /// Unbans a set of channel members.
    fn unban_channel_members(
        &self,
        channel_id: &Id,
        members: &[Id]
    ) -> impl Future<Output = Result<()>>;

    /// Removes a set of channel members.
    fn remove_channel_members(
        &self,
        channel_id: &Id,
        members: &[Id]
    ) -> impl Future<Output = Result<()>>;

    // -----------------------------------------------------------------
    // Generic Contact APIs
    // -----------------------------------------------------------------

    /// Looks up a contact by `Id`.
    fn contact(
        &self,
        id: &Id
    ) -> impl Future<Output = Result<Option<Contact>>>;

    /// Retrieves all contacts.
    fn contacts(
        &self
    ) -> impl Future<Output = Result<Vec<Contact>>>;

    /// Persists contact updates (remark, tags, muted, blocked …).
    fn update_contact(
        &self,
        contact: Contact
    ) -> impl Future<Output = Result<()>>;

    /// Removes a contact by `Id`.
    fn remove_contact(
        &self,
        id: &Id
    ) -> impl Future<Output = Result<()>>;

    /// Removes multiple contacts.
    fn remove_contacts(
        &self,
        ids: &[Id]
    ) -> impl Future<Output = Result<()>>;

    /// Clears all contacts.
    fn clear_contacts(
        &self,
    ) -> impl Future<Output = Result<()>>;
}
