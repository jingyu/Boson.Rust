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

// Migrated code that is not documented yet. Remove this allow as the crate is brought in line
// with the workspace lints.
#![allow(missing_docs)]

pub(crate) mod internal;
pub(crate) mod database;

pub mod client;
pub(crate) mod client_listeners;
pub mod options;
mod error;
pub mod messaging_client;

pub mod session_info;
pub mod session_listener;
pub mod connection_listener;

pub mod friend_request;

pub mod contact;
pub mod contact_listener;

pub mod invite_ticket;
pub mod channel;
pub mod channel_listener;

pub mod conversation;
pub mod content_type;
pub mod content_disposition;
pub mod message;
pub mod message_listener;

pub use error::{Error, Result};

pub use {
    options::{Options, OptionsBuilder},
    client::Client,

    messaging_client::MessagingClient,

    connection_listener::ConnectionListener,
    contact_listener::ContactListener,
    message_listener::MessageListener,
    session_listener::SessionListener,
    channel_listener::ChannelListener,

    session_info::SessionInfo,
    invite_ticket::InviteTicket,

    channel::{
        Permission,
        Role,
        Channel,
        ChannelMember,
        ChannelHandler,
        ChannelMemberHandler,
        ChannelEditorHandler,
    },

    contact::{
        Contact,
        ContactType,
        ContactEditor,
        ContactHandler,
        ContactEditorHandler
    },

    message::{
        Message,
        MessageContent,
        MessageBuilder,
        MessageType,
    },
    content_type::ContentType,

    content_disposition::{
        ContentDisposition,
        ContentDispositionType,
        HEADER_NAME as CONTENT_DISPOSITION_HEADER,
    },

    conversation::{
        Conversation,
        ConversationHandler
    },

    friend_request::{
        FriendRequest,
        FriendRequestHandler,
        FriendRequestListener
    },
};

pub use message::{
    MessageContentHandler,
    MessageBuilderHandler,
    MessageHandler,
};

pub(crate) use internal::MessageOriginated;
