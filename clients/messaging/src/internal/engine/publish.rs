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
    rc::Rc,
    sync::atomic::Ordering,
    time::{SystemTime, Duration},
};
use log::warn;
use rumqttc::{
    AsyncClient,
    QoS,
};
use serde_cbor::Value;
use boson_api::{
    CryptoContext,
    CryptoIdentity,
    Id,
    Identity,
};

use crate::{
    ContactHandler,
    Error,
    MessageType,
    MessageOriginated,
    Result,
};
use crate::internal::{
    PhotonChannel,
    PhotonContact,
    PhotonConversation,
    PhotonFriendRequest,
    PhotonMessage,
    Topic,
};
use crate::internal::rpc::{
    error::RPCError,
    response,
    request::RPCRequest,
};

use super::ClientEngine;
use super::mqtt::{MAX_MESSAGE_SIZE};

const RPC_TIMEOUT: Duration = Duration::from_secs(15);

impl ClientEngine {
    pub(super) fn origin_timestamp(&self) -> i64 {
        let now = boson_api::as_ms!(SystemTime::now()) as i64;
        let mut prev = self.origin_timestamp.load(Ordering::SeqCst);
        loop {
            let next = now.max(prev.saturating_add(1));
            match self.origin_timestamp.compare_exchange_weak(
                prev,
                next,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return next,
                Err(actual) => prev = actual,
            }
        }
    }

    pub(super) fn user_id(&self) -> &Id {
        self.user_identity.id()
    }

    pub(super) fn device_id(&self) -> &Id {
        self.device_identity.id()
    }

    pub(super) fn peer_id(&self) -> &Id {
        self.options.peer_id()
    }

    pub(super) fn advance_contacts_revision(&self, revision: i32) {
        self.contacts_revision.set(revision);
    }

    pub(crate) async fn put_contact(&self, contact: &PhotonContact) -> Result<()> {
        let revision = self.contacts_revision.get();
        self.repository
            .borrow_mut()
            .put_contact(revision, contact, contact.session_key())?;
        self.repository.borrow_mut().refresh_conversation(contact.id());
        Ok(())
    }

    pub(crate) fn get_channel(&self, id: &Id) -> Option<PhotonChannel> {
        self.repository.borrow_mut().load_channel(id).ok()?
    }

    pub(crate) fn put_channel(&self, channel: &PhotonChannel) -> Result<()> {
        let revision = self.contacts_revision.get();
        self.repository.borrow_mut().put_channel(revision, channel)?;
        self.repository.borrow_mut().refresh_conversation(channel.id());
        Ok(())
    }

    pub(crate) async fn remove_contact(&self, contact_id: &Id) {
        let revision = self.contacts_revision.get();
        if let Err(error) = self.repository
            .borrow_mut()
            .remove_contact(revision, contact_id)
        {
            warn!("Failed to remove contact {contact_id}: {error}");
        }
        self.repository.borrow_mut().remove_channel_locally(contact_id).ok();
        self.repository.borrow_mut().remove_conversation_cache(contact_id);
        self.blocked_contacts.borrow_mut().remove(contact_id);
    }

    pub(crate) async fn conversation_or_create(&self, id: &Id) -> Result<Rc<RefCell<PhotonConversation>>> {
        if let Ok(Some(conversation)) = self.repository.borrow_mut().load_conversation(id) {
            return Ok(conversation);
        };

        let contact = self
            .get_contact(id)
            .await
            .ok_or_else(|| Error::invalid_state(format!("No contact found for {id}")))?;
        let conversation = Rc::new(RefCell::new(
            PhotonConversation::new(contact)
        ));
        self.repository
            .borrow_mut()
            .cache_conversation(conversation.clone());

        Ok(conversation)
    }

    pub(crate) fn ensure_session_context<'a>(
        &self,
        conversation: &'a mut PhotonConversation,
    ) -> Result<&'a mut crate::internal::SessionContext> {
        conversation.ensure_session_context(&self.session_context_factory)
    }

    pub(crate) fn put_friend_request(&self, request: &PhotonFriendRequest) -> Result<()> {
        self.repository
            .borrow_mut()
            .put_friend_request(request)
    }
}

pub(super) fn seal_for(
    user_identity: &CryptoIdentity,
    device_id: &Id,
    service_context: &RefCell<CryptoContext>,
    recipient: &Id,
    message_type: i32,
    timestamp: i64,
    body: Vec<u8>,
    inner: Option<&Id>,
    what: &str,
) -> Result<(PhotonMessage, Vec<u8>)> {
    let body = match inner {
        Some(peer) => user_identity
            .encrypt(peer, &body)
            .map_err(|error| {
                Error::authentication(format!("Encrypting {what} failed: {error}"))
            })?,
        None => body,
    };
    let created_at = i64::try_from(timestamp)
        .map_err(|_| Error::encoding("Message timestamp is negative"))?;
    let message = PhotonMessage::bytes(
        PhotonMessage::message_id(device_id, timestamp)?,
        *recipient,
        MessageType::from_i32(message_type).unwrap(),
        created_at,
        Value::Bytes(body),
    );
    let encoded = message.serialize();
    let payload = service_context
        .borrow_mut()
        .encrypt(&encoded)
        .map_err(|error| {
            Error::authentication(format!("Encrypting {what} failed: {error}"))
        })?;
    Ok((message, payload))
}

/// Publishes an already sealed payload to the device outbox.
///
/// Used by the message builders, which hold the client handle but not the
/// [`Mqtt`] itself because they run on the caller's thread.
pub(crate) async fn publish_outbox(client: &AsyncClient, payload: Vec<u8>, what: &str) -> Result<()> {
    let payload_len = payload.len();
    let remaining = payload_len.checked_add(2 + Topic::DeviceOutbox.as_str().len() + 2)
        .ok_or_else(|| Error::invalid_input("MQTT packet size is out of range"))?;
    let mut value = remaining;
    let mut header = 1;
    loop {
        header += 1;
        if value < 128 {
            break;
        }
        value /= 128;
    }
    if remaining > MAX_MESSAGE_SIZE.saturating_sub(header) {
        return Err(Error::invalid_input("Message exceeds the MQTT packet size limit"));
    }

    client.publish(
        Topic::DeviceOutbox.as_str(),
        QoS::AtLeastOnce,
        false,
        payload
    )
    .await
    .map_err(|error| Error::invalid_state(format!("Publishing {what} failed: {error}")))
}

impl ClientEngine {
    /// Encrypts `message` for its recipient and publishes it to the device outbox.
    ///
    /// Shared by every outbound command (content, control/RPC, handshake) and by
    /// a few inbound-triggered follow-ups (contact removal sync, resync requests).
    pub(super) async fn send_message_internal(&self, mut message: PhotonMessage) -> Result<()> {
        use crate::MessageHandler;

        let payload = message.payload_as_bytes();
        let encrypted = if payload.is_empty() {
            Vec::new()
        } else {
            match message.message_type() {
                MessageType::Content => {
                    let conversation_id = message
                        .conversation_id()
                        .copied()
                        .unwrap_or_else(|| *message.recipient());
                    let conversation = self.conversation_or_create(&conversation_id).await?;
                    let mut conversation = conversation.borrow_mut();
                    let session = self.ensure_session_context(&mut conversation)?;
                    session.tx_crypto_context()?.encrypt(&payload)?
                }
                MessageType::Control => {
                    if message.recipient() == self.peer_id() {
                        payload.to_vec()
                    } else {
                        self.user_identity
                            .encrypt(message.recipient(), &payload)
                            .map_err(|error| {
                                Error::encoding(format!(
                                    "Encrypting message payload failed: {error}"
                                ))
                            })?
                    }
                }
                MessageType::State => {
                    return Err(Error::invalid_state(
                        "INTERNAL ERROR: messaging client is not supposed to send state messages",
                    ));
                }
                MessageType::Handshake => self
                    .user_identity
                    .encrypt(message.recipient(), &payload)
                    .map_err(|error| {
                        Error::encoding(format!(
                            "Encrypting message payload failed: {error}"
                        ))
                    })?,
            }
        };

        message.set_payload(encrypted);
        let encoded = message.serialize();
        let envelope = self
            .service_context
            .borrow_mut()
            .encrypt(&encoded)
            .map_err(|error| {
                Error::authentication(format!("Encrypting message failed: {error}"))
            })?;

        let mqtt_ref = self
            .mqtt_client
            .borrow();
        let mqtt = mqtt_ref
            .as_ref()
            .ok_or_else(|| Error::invalid_state("Messaging client is not running"))?;
        publish_outbox(mqtt, envelope, "message").await
    }

    /// Sends an RPC request to `recipient` and awaits the matching response,
    /// subject to [`RPC_TIMEOUT`].
    pub(super) async fn send_rpccall(
        &self,
        recipient: &Id,
        request: RPCRequest,
    ) -> Result<response::Value> {
        let timestamp = self.origin_timestamp();
        let method = request.method();
        let request = request.with_id(timestamp);
        let payload = request.serialize()?;
        let call = self
            .pending_calls
            .register(timestamp, method, *recipient)?;

        let message_id = PhotonMessage::message_id(self.device_identity.id(), timestamp)?;
        let message = PhotonMessage::bytes(
            message_id,
            *recipient,
            MessageType::Control,
            timestamp,
            Value::Bytes(payload),
        );

        tokio::time::timeout(RPC_TIMEOUT, async {
            self.send_message_internal(message).await?;
            call.await
        })
        .await
        .map_err(|_| {
            warn!("RPC '{method:?}' to {} timed out after {:?}", recipient, RPC_TIMEOUT);
            RPCError::timeout()
        })?
    }
}

