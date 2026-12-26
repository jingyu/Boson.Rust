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
use serde::{Serialize, Deserialize};
use serde_cbor::Value;

use boson_api::{utils, Id};
use crate::{
    Error,
    Message,
    MessageHandler,
    MessageContentHandler,
    MessageOriginated,
    MessageType,
    Result,
};
use super::photon_content::PhotonContent;

// ---------------------------------------------------------------------------
// Message
// ---------------------------------------------------------------------------
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct PhotonMessage {
    #[serde(rename = "v")]
    version: i32,

    #[serde(rename = "id", with = "utils::id")]
    id: Id,

    #[serde(rename = "r", with = "utils::id")]
    recipient: Id,

    #[serde(rename = "y")]
    message_type: i32,

    #[serde(
        rename = "f",
        default,
        with = "utils::id_opt",
    )]
    from: Option<Id>,

    #[serde(
        rename = "c",
        default,
        skip_serializing_if = "utils::is_default"
    )]
    created_at: i64,

    #[serde(rename = "p")]
    pub(crate) payload: Value,

    #[serde(skip)]
    rid: i64,
    #[serde(skip)]
    conversation_id: Option<Id>,
    #[serde(skip)]
    sent_at: Option<i64>,
    #[serde(skip)]
    received_at: Option<i64>,

    #[serde(skip)]
    pub(crate) content: Option<PhotonContent>,
}

impl PhotonMessage {
    pub(crate) const VERSION: i32 = 2;

    pub(crate) fn bytes(
        id: Id,
        recipient: Id,
        message_type: MessageType,
        created_at: i64,
        payload: Value,
    ) -> Self {
        Self {
            rid: 0,
            version: Self::VERSION,
            id,
            recipient,
            message_type: message_type as i32,
            from: None,
            created_at,
            payload,
            received_at: None,
            sent_at: None,
            content: None,
            conversation_id: None,
        }
    }

    pub(crate) fn content(
        id: Id,
        recipient: Id,
        created_at: i64,
        content: PhotonContent,
    ) -> Self {
        let encoded = content.serialize();
        let mut message = Self::bytes(
            id,
            recipient,
            MessageType::Content,
            created_at,
            Value::Bytes(encoded),
        );
        message.content = Some(content);
        message
    }

    pub(crate) fn restore(
        rid: i64,
        version: i32,
        conversation_id: Option<Id>,
        id: Id,
        recipient: Id,
        message_type: MessageType,
        from: Option<Id>,
        created_at: i64,
        payload: Value,
        sent_at: i64,
        received_at: i64,
    ) -> Result<Self> {
        if version != Self::VERSION {
            return Err(Error::encoding(
                format!("Unsupported message version: {version}")
            ));
        }

        Ok(
            Self {
                rid,
                version,
                id,
                recipient,
                message_type: message_type as i32,
                from,
                created_at,
                payload,
                sent_at: if sent_at > 0 { Some(sent_at) } else { None },
                received_at: if received_at > 0 { Some(received_at) } else { None },
                content: None,
                conversation_id,
            }
        )
    }

    pub(crate) fn set_payload(&mut self, payload: Vec<u8>) {
        self.payload = Value::Bytes(payload);
        self.content = None;
    }

    pub(crate) fn set_conversation_id(&mut self, conversation_id: Id) {
        self.conversation_id = Some(conversation_id);
    }

    pub(crate) fn set_converstation_id(&mut self, conv_id: Id) {
        self.conversation_id = Some(conv_id);
    }

    pub(crate) fn set_from(&mut self, from: Id) {
        self.from = Some(from);
    }

    pub(crate) fn set_sent(&mut self, sent_at: i64) {
        self.sent_at = Some(sent_at);
    }

    pub(crate) fn set_received(&mut self) {
        self.received_at = Some(boson_api::as_ms!(SystemTime::now()) as i64);
    }

    pub(crate) fn set_rid(&mut self, rid: i64) {
        self.rid = rid;
    }

    pub(crate) fn from_or_throw(&self) -> Result<&Id> {
        self.from.as_ref().ok_or_else(|| {
            Error::invalid_state("Message sender is not set")
        })
    }

    pub(crate) fn set_content(&mut self, content: PhotonContent) {
        self.content = Some(content);
    }

    pub(crate) fn version(&self) -> i32 {
        self.version
    }

    pub(crate) fn created_ms(&self) -> i64 {
        self.created_at
    }

    pub(crate) fn sent_ms(&self) -> Option<i64> {
        self.sent_at
    }

    pub(crate) fn received_ms(&self) -> Option<i64> {
        self.received_at
    }

    pub(crate) fn serialize(&self) -> Vec<u8> {
        serde_cbor::to_vec(self).expect("Serializing PhotonMessage failed")
    }
}

impl MessageOriginated for PhotonMessage {
    fn id(&self) -> &Id {
        &self.id
    }

    fn timestamp(&self) -> i64 {
        self.created_at
    }
}

impl MessageHandler for PhotonMessage {
    fn id(&self) -> &Id {
        &self.id
    }

    fn rid(&self) -> i64 {
        self.rid
    }

    fn conversation_id(&self) -> Option<&Id> {
        self.conversation_id.as_ref()
    }

    fn recipient(&self) -> &Id {
        &self.recipient
    }

    fn message_type(&self) -> MessageType {
        MessageType::try_from(self.message_type).unwrap()
    }

    fn from(&self) -> Option<&Id> {
        self.from.as_ref()
    }

    fn created_at(&self) -> SystemTime {
        boson_api::from_ms!(self.created_at as u64)
    }

    fn received_at(&self) -> Option<SystemTime> {
        self.received_at.map(|ts| boson_api::from_ms!(ts as u64))
    }

    fn sent_at(&self) -> Option<SystemTime> {
        self.sent_at.map(|ts| boson_api::from_ms!(ts as u64))
    }

    fn payload_as_bytes(&self) -> &[u8] {
        if let Value::Bytes(ref bytes) = self.payload {
            bytes
        } else {
            &[]
        }
    }

    fn payload_as_content(&self) -> Option<Box<dyn MessageContentHandler>> {
        self.content.clone().map(|content| Box::new(content) as Box<dyn MessageContentHandler>)
    }
}

impl From<PhotonMessage> for Message {
    fn from(message: PhotonMessage) -> Self {
        Box::new(message) as Message
    }
}

impl From<Message> for PhotonMessage {
    fn from(value: Message) -> Self {
        let value: Box<dyn Any> = value;
        *value
            .downcast::<Self>()
            .expect("not a PhotonMessage object")
    }
}

#[cfg(test)]
#[path = "../unitests/test_message.rs"]
mod test_message;
