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
    future::Future,
    pin::Pin,
    sync::Arc,
};

use boson_api::Id;

use crate::{
    content_type,
    ContentDisposition,
    Error,
    Message,
    MessageListener,
    Result,
    CONTENT_DISPOSITION_HEADER,
};
use crate::internal::PhotonContent;
use super::photon_content::ContentFormat;

use crate::MessageBuilderHandler;

use super::{
    verticle,
    verticle::Event,
};

pub struct ClientMessageBuilder {
    recipient: Option<Id>,
    verticle_tx: Option<tokio::sync::mpsc::UnboundedSender<Event>>,
    message_listener: Arc<dyn MessageListener>,
    content: PhotonContent,
    body_set: bool,
}

impl ClientMessageBuilder {
    pub(crate) fn new(
        recipient: Option<Id>,
        verticle_tx: Option<tokio::sync::mpsc::UnboundedSender<Event>>,
        message_listener: Arc<dyn MessageListener>,
    ) -> Self {
        Self {
            recipient,
            verticle_tx,
            message_listener,
            content: PhotonContent::empty(),
            body_set: false,
        }
    }
}

impl From<ClientMessageBuilder> for Box<dyn MessageBuilderHandler> {
    fn from(builder: ClientMessageBuilder) -> Self {
        Box::new(builder)
    }
}

impl MessageBuilderHandler for ClientMessageBuilder {
    fn with_to(mut self: Box<Self>, to: &Id) -> Box<dyn MessageBuilderHandler> {
        self.recipient = Some(*to);
        self
    }

    fn with_content_type(mut self: Box<Self>, content_type: &str) -> Box<dyn MessageBuilderHandler> {
        self.content.set_header(content_type::HEADER_NAME, content_type);
        self
    }

    fn with_content_disposition(mut self: Box<Self>, disposition: ContentDisposition) -> Box<dyn MessageBuilderHandler> {
        let value = disposition.value();
        self.content.set_header(CONTENT_DISPOSITION_HEADER, value);
        self
    }

    fn with_content_text(mut self: Box<Self>, text: &str) -> Box<dyn MessageBuilderHandler> {
        let headers = self.content.headers_cbor().clone();
        self.content = PhotonContent::text_with_headers(headers, text);
        self.body_set = true;
        self
    }

    fn with_content_binary(mut self: Box<Self>, data: Vec<u8>) -> Box<dyn MessageBuilderHandler> {
        let headers = self.content.headers_cbor().clone();
        self.content = PhotonContent::binary_with_headers(headers, data);
        self.body_set = true;
        self
    }

    fn with_content_object(mut self: Box<Self>, object: serde_json::Value) -> Box<dyn MessageBuilderHandler> {
        let headers = self.content.headers_cbor().clone();
        self.content = PhotonContent::object_with_headers(headers, &object)
            .expect("JSON value should serialize to CBOR");
        self.body_set = true;
        self
    }

    fn with_header(mut self: Box<Self>, key: &str, value: &str) -> Box<dyn MessageBuilderHandler> {
        self.content.set_header(key, value);
        self
    }

    fn send(self: Box<Self>) -> Pin<Box<dyn Future<Output = Result<Message>> + Send>> {
        Box::pin(async move {
            let recipient = self
                .recipient
                .ok_or_else(|| Error::invalid_input("Message recipient is required"))?;

            if !self.body_set {
                return Err(Error::invalid_input("Message content is required"));
            }

            let sender = self
                .verticle_tx
                .ok_or_else(|| Error::invalid_state("Messaging client is not running"))?;

            let mut content = self.content;
            if !content.headers_cbor().contains_key(content_type::HEADER_NAME) {
                let default = match content.format() {
                    ContentFormat::Text => None,
                    ContentFormat::Binary => Some(
                        content_type::ContentType::ApplicationOctetStream.as_str(),
                    ),
                    ContentFormat::Object => Some(
                        content_type::ContentType::ApplicationCbor.as_str(),
                    ),
                };
                if let Some(default) = default {
                    content.set_header(content_type::HEADER_NAME, default);
                }
            }

            let (promise, future) = verticle::Promise::pair();
            sender
                .send(verticle::Event::ContentMessage(
                    verticle::Body(
                        (recipient, content),
                        promise,
                    ),
                ))
                .map_err(|_| Error::invalid_state("Messaging verticle event channel closed"))?;

            let message = future.await?;
            self.message_listener.on_sent(&message);
            Ok(message)
        })
    }
}
