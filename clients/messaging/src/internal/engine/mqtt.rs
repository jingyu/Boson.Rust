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
    future::Future,
    pin::Pin,
    rc::Rc,
    result::Result as StdResult,
    sync::Arc,
    time::Duration,
};
use futures::{
    stream::FuturesUnordered,
    FutureExt,
};
use log::{debug, error, info, trace, warn};
use tokio::time::Instant;
use rumqttc::{
    AsyncClient,
    Event,
    Incoming,
    MqttOptions,
    Outgoing,
    QoS,
    SubscribeFilter,
    TlsConfiguration,
    Transport,
    tokio_rustls::rustls::ClientConfig
};

use boson_api::Identity;
use crate::{Error, Result};
use crate::internal::{
    topic::Topic,
    engine::ClientEngine
};

#[path = "tls_verifier.rs"]
mod tls_verifier;
use tls_verifier::CertVerifier;

pub(crate) type Client = AsyncClient;
pub(crate) type ClientHandle = RefCell<Option<AsyncClient>>;

pub(super) const MAX_MESSAGE_SIZE: usize = 256 * 1024;
pub(super) const MAX_INCOMING_PACKET_SIZE: usize = 16 * 1024 * 1024;


// ---------------------------------------------------------------------------
// Transport state
// ---------------------------------------------------------------------------

impl ClientEngine {
    pub(crate) fn is_open(&self) -> bool {
        self.mqtt_client.borrow().is_some()
    }

    fn client(&self) -> Result<AsyncClient> {
        self.mqtt_client
            .borrow()
            .clone()
            .ok_or_else(|| Error::invalid_state("Messaging client is not running"))
    }

    pub(super) fn password(&self) -> Result<String> {
        let nonce = boson_api::random_bytes(16);
        let signature = self.device_identity
            .sign(&nonce)
            .map_err(|error| Error::authentication(error.to_string()))?;

        let mut proof = Vec::with_capacity(nonce.len() + signature.len());
        proof.extend_from_slice(&nonce);
        proof.extend_from_slice(&signature);

        Ok(bs58::encode(proof).into_string())
    }

    pub(crate) async fn connect(
        &self,
        contacts_revision: i32,
        on_connecting: impl FnOnce(),
    ) -> Result<()> {
        let options = &self.options;

        let endpoint = self.options.peer_endpoint().clone();
        let host = endpoint.host_str().unwrap().to_string();
        let port = endpoint.port().unwrap();

        on_connecting();

        let client_id = self.device_identity.id().to_string();
        let user_id   = self.user_identity.id().to_string();

        let mut opts = MqttOptions::new(client_id.clone(), host, port);
        let advertised_revision = if contacts_revision == 0 {
            i32::MAX
        } else {
            contacts_revision
        };
        let credentials = format!(
            "{}?contactsRevision={}",
            self.password()?,
            advertised_revision
        );
        opts.set_credentials(&user_id, &credentials);
        opts.set_keep_alive(Duration::from_secs(30));
        opts.set_clean_session(false);
        opts.set_max_packet_size(MAX_INCOMING_PACKET_SIZE, MAX_MESSAGE_SIZE);

        let using_tls = endpoint.scheme() == "mqtts" ||
                        endpoint.scheme() == "ssl" ||
                        port == 9083;
        if using_tls {
            let verifier = CertVerifier::new(Some(*options.peer_id()));
            let client_config = ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(verifier))
                .with_no_client_auth();

            let tls_config = TlsConfiguration::Rustls(Arc::new(client_config));
            opts.set_transport(Transport::tls_with_config(tls_config));
        }

        info!(
            "Connecting to messaging server at {} (TLS: {})",
            endpoint, using_tls
        );
        debug!(
            "MQTT client options: clientId={}, username={}, keepAlive=30s, cleanSession=false",
            client_id,
            self.user_identity.id()
        );

        let (client, eventloop) = AsyncClient::new(opts, 32);
        *self.mqtt_client.borrow_mut() = Some(client);
        *self.mqtt_eventloop.lock().await = Some(eventloop);
        Ok(())
    }

    pub(crate) async fn disconnect(&self) -> Result<()> {
        let Some(client) = self.mqtt_client.borrow_mut().take() else {
            debug!("Disconnect called but no MQTT client is active");
            return Ok(());
        };

        info!("Disconnecting from messaging server");
        client.disconnect().await
            .map_err(|error| {
                error!("Failed to disconnect from messaging server: {error}");
                Error::invalid_state(format!("Disconnecting from messaging server error: {error}"))
            })
    }

    /// Drops the client without a disconnect handshake.
    pub(crate) fn close(&self) {
        self.mqtt_client.borrow_mut().take();
    }

    pub(crate) fn clear_eventloop(&self) {
        if let Ok(mut eventloop) = self.mqtt_eventloop.try_lock() {
            eventloop.take();
        }
    }

    pub(crate) async fn poll(&self) -> StdResult<Event, rumqttc::ConnectionError> {
        let mut transport = self.mqtt_eventloop.lock().await;
        match transport.as_mut() {
            Some(eventloop) => eventloop.poll().await,
            None => {
                drop(transport);
                std::future::pending().await
            }
        }
    }

    pub(crate) async fn subscribe_topics(&self) -> Result<()> {
        debug!("Subscribing to MQTT topics: UserInbox, UserOutbox, DeviceInbox");
        let topics = [
            SubscribeFilter::new(Topic::UserInbox.to_string(), QoS::AtLeastOnce),
            SubscribeFilter::new(Topic::UserOutbox.to_string(), QoS::AtLeastOnce),
            SubscribeFilter::new(Topic::DeviceInbox.to_string(), QoS::AtLeastOnce),
        ];
        self.client()?.subscribe_many(topics).await.map_err(|e| {
            error!("Failed to subscribe to MQTT topics: {e}");
            Error::invalid_state(format!("Subscribing topics failed: {e}"))
        })
    }

    pub(crate) fn refresh_credentials(&self, password: &str) {
        debug!("Refreshing MQTT credentials");
        let username = self.options.user_id().to_base58();
        let mut transport = self.mqtt_eventloop.try_lock()
            .expect("MQTT polling must finish before dispatch");
        if let Some(eventloop) = transport.as_mut() {
            eventloop.mqtt_options.set_credentials(username, password);
            debug!("MQTT credentials refreshed successfully");
        }
    }
}

// ---------------------------------------------------------------------------
// Transport event dispatch
// ---------------------------------------------------------------------------

impl ClientEngine {
    pub(crate) async fn poll_event(&self) -> Result<Event> {
        if let Some(deadline) = self.reconnect_at.get() {
            tokio::time::sleep_until(deadline).await;
        }
        self.poll().await.map_err(|error| {
            Error::invalid_state(format!("MQTT polling failed: {error}"))
        })
    }

    pub(crate) fn poll_event_error(&self, error: &str) {
        self.on_transport_error(error);
    }

    pub(crate) fn dispatch_event(
        self: &Rc<Self>,
        event: Event,
        pending: &mut FuturesUnordered<Pin<Box<dyn Future<Output = ()>>>>,
    ) {
        match event {
            Event::Incoming(Incoming::ConnAck(connack)) => {
                self.on_connection_ack(connack, pending);
            }
            Event::Incoming(Incoming::SubAck(suback)) => {
                self.on_subscription_ack(suback);
            }
            Event::Incoming(Incoming::Publish(publish)) => {
                self.on_publish(publish, pending);
            }
            Event::Incoming(Incoming::PubAck(puback)) => {
                trace!("Received PubAck for packet id {}", puback.pkid);
            }
            Event::Incoming(Incoming::PingResp) => {
                trace!("Received ping response from messaging server.");
            }
            Event::Incoming(Incoming::Disconnect) => {
                warn!("Messaging server sent DISCONNECT");
                // TODO: Handle server-initiated disconnect if necessary
            }
            Event::Incoming(_) => {}
            Event::Outgoing(Outgoing::Publish(packet_id)) => {
                trace!("Sent outgoing MQTT publish packet id {}", packet_id);
            }
            Event::Outgoing(_) => {}
        }
    }

    fn on_connection_ack(
        self: &Rc<Self>,
        conack: rumqttc::ConnAck,
        pending: &mut FuturesUnordered<Pin<Box<dyn Future<Output = ()>>>>,
    ) {
        debug!(
            "Received ConnAck from messaging server with code {:?} and session present {}",
            conack.code,
            conack.session_present
        );

        if conack.code != rumqttc::ConnectReturnCode::Success {
            warn!("Messaging MQTT connection was rejected with code {:?}", conack.code);
            return;
        }

        self.ready.set(false);
        info!(
            "Connected to messaging server (session_present: {})",
            conack.session_present
        );
        if !self.connected.replace(true) {
            self.listeners.on_connected();
        }

        debug!(
            "Subscribing to topics: [{}, {}, {}]",
            &Topic::UserInbox,
            &Topic::UserOutbox,
            &Topic::DeviceInbox
        );

        let cloned_server = self.clone();
        pending.push(
            async move {
                if !cloned_server.is_open() {
                    error!("MQTT transport disappeared before subscription");
                    cloned_server.close_transport();
                    return;
                }
                if let Err(error) = cloned_server.subscribe_topics().await {
                    error!("Failed to subscribe topics: {error}");
                    cloned_server.close_transport();
                }
            }
            .boxed_local(),
        );
    }

    fn on_subscription_ack(
        self: &Rc<Self>,
        suback: rumqttc::SubAck
    ) {
        debug!(
            "Received SubAck for packet {:?}, return codes: {:?}",
            suback.pkid, suback.return_codes
        );

        let accepted = suback.return_codes.len() == 3
            && suback.return_codes.iter()
                .all(|code| matches!(code, rumqttc::SubscribeReasonCode::Success(_)));

        if !accepted {
            error!("Messaging MQTT topic subscription was rejected");
            self.close_transport();
            return;
        }

        if !self.connected.replace(true) {
            self.listeners.on_connected();
        }
    }

    fn on_transport_error(&self, error: &str) {
        self.ready.set(false);

        let reason = format!("Messaging MQTT connection failed: {error}");
        self.pending_calls.clear(&reason);

        if self.connected.replace(false) {
            self.listeners.on_disconnected();
        }
        if !self.running.get() {
            return;
        }

        match self.password() {
            Ok(password) => self.refresh_credentials(&password),
            Err(error) => {
                error!("Failed to refresh MQTT credentials: {error}");
                self.close_transport();
                return;
            }
        }
        warn!("Messaging MQTT connection error: {error}");
        debug!("Waiting 2s before reconnecting...");
        self.reconnect_at
            .set(Some(Instant::now() + Duration::from_secs(2)));
    }
}
