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
    hash::Hash,
    time::SystemTime,
};

use boson_api::Id;
use crate::{
    InviteTicket,
    Conversation,
    ConversationHandler,
    Error,
    MessageHandler,
    Result,
    contact::{Contact, ContactType},
    ContactHandler,
};
use super::{
    PhotonContact,
    PhotonMessage,
    SessionContext,
    SessionContextFactory,
};

#[derive(Clone)]
pub struct PhotonConversation {
    contact         : PhotonContact,
    session_context : Option<SessionContext>,

    last_message    : Option<PhotonMessage>,
    preview         : Option<String>,
}

impl PhotonConversation {
    pub(crate) const MAX_SNIPPET_LENGTH: usize = 128;

    pub(crate) fn new(contact: PhotonContact) -> Self {
        Self::with_message(contact, None)
    }

    pub(crate) fn with_message(
        contact: PhotonContact,
        message: Option<PhotonMessage>,
    ) -> Self {
        let mut conversation = Self {
            contact,
            last_message: None,
            preview: None,
            session_context: None,
        };

        if let Some(message) = message {
            let _ = conversation.update(message);
        }
        conversation
    }

    fn preview_for(message: &PhotonMessage) -> Result<Option<String>> {
        let Some(content) = message.payload_as_content() else {
            return Ok(None);
        };
        let content_type = content.content_type();
        let snippet = if content_type.starts_with("text/") {
            let Ok(body) = content.as_text() else {
                return Ok(None);
            };
            let body = body.trim();
            if body.chars().count() < Self::MAX_SNIPPET_LENGTH {
                body.to_string()
            } else {
                format!("{}...", body.chars().take(Self::MAX_SNIPPET_LENGTH - 3).collect::<String>())
            }
        } else if content_type.starts_with("image/") {
            "(Image)".into()
        } else if content_type.starts_with("audio/") {
            "(Audio)".into()
        } else if content_type.starts_with("video/") {
            "(Video)".into()
        } else if content_type.starts_with(InviteTicket::CONTENT_TYPE) {
            "(Invitation)".into()
        } else if content.content_disposition().is_some() {
            "(Attachment)".into()
        } else {
            "(Unknown)".into()
        };

        Ok(Some(snippet))
    }

    pub(crate) fn update(&mut self, message: PhotonMessage) -> Result<()> {
        if message.conversation_id()
            .map(|id| id != self.contact.id())
            .unwrap_or(true) {
            return Err(Error::invalid_input("Message does not match the conversation"));
        }

        self.preview = Self::preview_for(&message)?;
        self.last_message = Some(message);
        Ok(())
    }

    /// Swaps in a freshly stored contact, keeping the cached session context
    /// unless the session key or the contact type changed.
    pub(crate) fn refresh_contact(&mut self, contact: PhotonContact) {
        if self.contact.session_key() != contact.session_key()
            || self.contact.contact_type != contact.contact_type
        {
            self.session_context = None;
        }
        self.contact = contact;
    }

    pub(crate) fn ensure_session_context(
        &mut self,
        factory: &SessionContextFactory,
    ) -> Result<&mut SessionContext> {
        if self.session_context.is_none() {
            self.session_context = Some(factory.create(&self.contact)?);
        }
        Ok(self.session_context.as_mut().unwrap())
    }

    /// Creates an owned snapshot without the crypto context, for API results.
    pub(crate) fn snapshot(&self) -> Self {
        Self {
            contact: self.contact.clone(),
            session_context: None,
            last_message: self.last_message.clone(),
            preview: self.preview.clone(),
        }
    }
}

impl PartialEq for PhotonConversation {
    fn eq(&self, other: &Self) -> bool {
        self.id() == other.id()
    }
}

impl Hash for PhotonConversation {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        0x6030AC0A.hash(state);
        self.id().hash(state);
    }
}

impl ConversationHandler for PhotonConversation {
    fn id(&self) -> &Id {
        self.contact.id()
    }

    fn contact(&self) -> Contact {
        self.contact.clone().into()
    }

    fn is_channel(&self) -> bool {
        self.contact.contact_type() == ContactType::Channel
    }

    fn preview(&self) -> Result<Option<&str>> {
        Ok(self.preview.as_deref())
    }

    fn updated_at(&self) -> Option<SystemTime> {
        self.last_message.as_ref()
            .and_then(|message| message.received_at().or(message.sent_at()))
    }
}

impl Into<Conversation> for PhotonConversation {
    fn into(self) -> Conversation {
        Box::new(self)
    }
}

impl From<Conversation> for PhotonConversation {
    fn from(value: Conversation) -> Self {
        let value: Box<dyn Any> = value;
        *value
            .downcast::<Self>()
            .expect("not a PhotonConversation object")
    }
}
