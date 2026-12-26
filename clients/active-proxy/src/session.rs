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

use futures::future::LocalBoxFuture;
use log::{debug, error, info, warn};
use futures::future::join_all;
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    net::{SocketAddr, ToSocketAddrs},
    rc::{Rc, Weak},
    time::{Duration, SystemTime},
};
use tokio::{net::TcpStream, task, time};

use super::{
    connection::ProxyConnection, connection_handler::ConnectionHandler,
    connection_registry::ConnectionRegistry, options::AnnouncePeerHandler,
    verticle::VerticleOptions, Error, LocalBoxHandler, LocalBoxTimerClient as TimerClient, Result,
};
use boson_api::{
    cryptobox, elapsed_ms,
    crypto_identity::CryptoIdentity,
    signature, CryptoContext, Id, Identity, PeerBuilder, PeerInfo,
};

const PERIODIC_CHECK_INTERVAL: u64 = 15 * 1000; // 15 seconds
const IDLE_CHECK_INTERVAL: u128 = 60 * 1000; // 1 minute
const STOP_DELAY: u64 = 5 * 1000; // 5 seconds
const RE_ANNOUNCE_INTERVAL: u128 = 60 * 60 * 1000; // 60 minutes
const MAX_IDLE_TIME: u128 = 5 * 60 * 1000; // 5 minutes
const RECONNECT_BASE_DELAY: u64 = 5 * 1000; // 5 seconds
const MAX_RECONNECT_FAILURES: i32 = 12; // caps retry delay at 1 minute
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

pub trait ConnectionStatusListener {
    fn connected(&self) {}
    fn disconnected(&self) {}
}

struct SessionConfig {
    user_id: Id,
    peerid: Id,
    announce_peer_enabled: bool,
    announce_peer_handler: Option<AnnouncePeerHandler>,
    name_access_enabled: bool,
}

pub(crate) struct ProxySession {
    cfg: SessionConfig,

    service_addr: SocketAddr,

    upstream_addr: SocketAddr,
    upstream_endpoint: String,

    device_identity: CryptoIdentity,

    client_session_keypair: RefCell<Option<cryptobox::KeyPair>>,
    peer_context: Rc<RefCell<CryptoContext>>,
    session_context: Rc<RefCell<Option<CryptoContext>>>,

    // Plain-value state lives in `Cell`s: no runtime borrow tracking and no panics on re-entry.
    connected: Cell<bool>,
    next_connection_id: Cell<i32>,
    pending_connects: Cell<i32>,
    max_connections: Cell<i32>,
    name_access: Cell<bool>,
    connect_failures: Cell<i32>,
    reconnect_scheduled: Cell<bool>,

    peer_info: RefCell<Option<PeerInfo>>,

    connection_map: RefCell<HashMap<i32, Rc<ProxyConnection>>>,
    connections: RefCell<ConnectionRegistry<ProxyConnection>>,

    running: Cell<bool>,
    dangling_timestamp: Cell<SystemTime>,
    idle_timestamp: Cell<SystemTime>,
    last_announce_timestamp: Cell<SystemTime>,
    last_idle_check_timestamp: Cell<SystemTime>,

    connection_status_listener: RefCell<Option<Rc<dyn ConnectionStatusListener>>>,

    timer_client: TimerClient,
}

impl ProxySession {
    pub(crate) fn new(options: VerticleOptions, timer_client: TimerClient) -> Result<Rc<Self>> {
        let rest = options
            .service_endpoint
            .strip_prefix("tcp://")
            .unwrap_or(&options.service_endpoint);

        let service_addr = rest
            .to_socket_addrs()
            .map_err(|e| {
                error!("Failed to resolve address '{rest}', network error: {e}");
                Error::invalid_input(format!("Bad remote service address: {rest}"))
            })?
            .next()
            .ok_or_else(|| {
                error!("No valid address found for '{rest}', network error!!!");
                Error::network(format!("No valid address found for '{rest}'!"))
            })?;

        let device_kp = signature::KeyPair::from(options.device_key);
        let device_identity = CryptoIdentity::from(device_kp);
        let peer_context = device_identity.create_crypto_context(&options.service_peerid)?;

        let cfg = SessionConfig {
            peerid: options.service_peerid,
            announce_peer_enabled: options.announce_peer_enabled,
            announce_peer_handler: options.announce_peer_handler,
            name_access_enabled: options.name_access_enabled,
            user_id: options.user_id,
        };

        Ok(Rc::new(Self {
            cfg,
            service_addr,

            upstream_addr: options.upstream_addr,
            upstream_endpoint: options.upstream_endpoint,
            device_identity,

            peer_info: RefCell::new(None),

            client_session_keypair: RefCell::new(None),
            peer_context: Rc::new(RefCell::new(peer_context)),
            session_context: Rc::new(RefCell::new(None)),
            connected: Cell::new(false),
            next_connection_id: Cell::new(0),
            max_connections: Cell::new(1),
            name_access: Cell::new(false),
            connect_failures: Cell::new(0),
            reconnect_scheduled: Cell::new(false),
            pending_connects: Cell::new(0),
            connection_map: RefCell::new(HashMap::new()),
            connections: RefCell::new(ConnectionRegistry::new()),
            running: Cell::new(false),
            timer_client,

            dangling_timestamp: Cell::new(SystemTime::UNIX_EPOCH),
            idle_timestamp: Cell::new(SystemTime::UNIX_EPOCH),
            last_announce_timestamp: Cell::new(SystemTime::UNIX_EPOCH),
            last_idle_check_timestamp: Cell::new(SystemTime::UNIX_EPOCH),
            connection_status_listener: RefCell::new(None),
        }))
    }

    fn user_id(&self) -> &Id {
        &self.cfg.user_id
    }
    fn peer_id(&self) -> &Id {
        &self.cfg.peerid
    }

    pub(crate) fn _set_connection_listener(
        &self,
        listener: Option<Rc<dyn ConnectionStatusListener>>,
    ) {
        *self.connection_status_listener.borrow_mut() = listener;
    }

    // Arms the periodic maintenance timer; the service connection is made later by `start`.
    pub(crate) fn init(self: &Rc<Self>) -> Result<()> {
        self.last_idle_check_timestamp.set(SystemTime::now());

        self.running.set(true);
        if let Err(e) = self.setup_periodic_tasks() {
            self.running.set(false);
            return Err(e);
        }

        debug!("Proxy session {} started", self.peer_id());
        Ok(())
    }

    pub(crate) async fn start(self: &Rc<Self>) -> Result<()> {

        info!("Proxy session {} is connecting to {}", self.peer_id(), self.service_addr);
        if let Err(e) = self.connect().await {
            warn!("Proxy session {} failed to make its initial connection: {e}; retrying with backoff",
                self.peer_id());
            self.schedule_reconnect();
        }

        Ok(())
    }

    fn setup_periodic_tasks(self: &Rc<Self>) -> Result<()> {
        let session = self.clone();
        let _ = self.timer_client.add_timer(
            PERIODIC_CHECK_INTERVAL,
            Some(PERIODIC_CHECK_INTERVAL),
            LocalBoxHandler::new(move |_| {
                let session = session.clone();
                Box::pin(async move {
                    session.periodic_check();
                })
            }),
        )?;
        Ok(())
    }

    pub(crate) async fn stop(self: &Rc<Self>) {
        if !self.running.get() {
            return;
        }

        debug!("Proxy session {} is stopping ...", self.peer_id());
        self.running.set(false);

        // Detach everything first, then close all connections concurrently.
        let conns: Vec<_> = self.connection_map.borrow_mut().drain().map(|(_, c)| c).collect();
        self.connections.borrow_mut().clear();
        join_all(conns.iter().map(|conn| conn.close())).await;

        if self.connected.replace(false) {
            if let Some(listener) = self.connection_status_listener.borrow().as_ref() {
                listener.disconnected();
            }
        }

        info!("Proxy session {} stopped", self.peer_id());
    }

    fn periodic_check(self: Rc<Self>) {
        self.try_close_idle_connections();
        self.health_check();
        self.try_announce_peer();
    }

    fn try_close_idle_connections(self: &Rc<Self>) {
        let now = SystemTime::now();
        if elapsed_ms!(self.last_idle_check_timestamp.get()) < IDLE_CHECK_INTERVAL {
            return;
        }
        self.last_idle_check_timestamp.set(now);

        let (size, in_flight) = {
            let registry = self.connections.borrow();
            (registry.size(), registry.in_flight())
        };
        info!(
            "STATUS: session={}, connections={size}, inFlight={in_flight}",
            self.peer_id()
        );

        let idle_timestamp = self.idle_timestamp.get();
        if in_flight != 0
            || idle_timestamp == SystemTime::UNIX_EPOCH
            || size <= 1
            || elapsed_ms!(idle_timestamp) < MAX_IDLE_TIME
        {
            return;
        }

        info!("Session {} closing the idle connections...", self.peer_id());
        // All connections are idle here (inFlight == 0); keep one and close the rest.
        let idle_ids = self.connections.borrow().connections();
        for id in idle_ids.into_iter().skip(1) {
            self.connections.borrow_mut().remove(id);
            let conn = self.connection_map.borrow_mut().remove(&id);
            if let Some(conn) = conn {
                task::spawn_local(async move {
                    let _ = conn.close().await;
                });
            }
        }
    }

    fn health_check(self: &Rc<Self>) {
        let conn_ids = self.connections.borrow().connections();
        for id in conn_ids {
            let conn = { self.connection_map.borrow().get(&id).cloned() };
            if let Some(conn) = conn {
                task::spawn_local(async move {
                    let _ = conn.check_keepalive().await;
                });
            }
        }
    }

    fn try_announce_peer(self: &Rc<Self>) {
        let Some(peer) = self.peer_info.borrow().clone() else {
            return;
        };
        let Some(handler) = self.cfg.announce_peer_handler.clone() else {
            return;
        };
        if elapsed_ms!(self.last_announce_timestamp.get()) < RE_ANNOUNCE_INTERVAL {
            return;
        }

        info!("Session {} announcing peer info {peer} ...", self.peer_id());
        self.last_announce_timestamp.set(SystemTime::now());

        let session = self.clone();
        task::spawn_local(async move {
            match handler.announce(peer).await {
                Ok(_) => info!("Session {} peer info announced", session.peer_id()),
                Err(e) => {
                    error!(
                        "Session {} failed to announce peer info: {e}",
                        session.peer_id()
                    );
                    // retry after 1 minute
                    session.last_announce_timestamp.set(
                        SystemTime::now()
                            - Duration::from_millis((RE_ANNOUNCE_INTERVAL - 60_000) as u64),
                    );
                }
            }
        });
    }

    fn reset(&self) {
        self.connected.set(false);
        self.dangling_timestamp.set(SystemTime::UNIX_EPOCH);
    }

    fn needs_new_connection(&self) -> bool {
        if !self.running.get() {
            return false;
        }

        let registry = self.connections.borrow();
        let pending = self.pending_connects.get() as usize;

        // Count in-flight dials against the ceiling so concurrent busy/close handlers cannot
        // over-provision past max_connections while a CONNECT is still pending.
        if registry.size() + pending >= self.max_connections.get() as usize {
            return false;
        }

        // A new connection is needed only when there is no idle (or pending) spare ready to serve
        // the next CONNECT.
        let spares = (registry.size() - registry.in_flight()) + pending;
        spares == 0
    }

    fn schedule_reconnect(self: &Rc<Self>) {
        if !self.running.get() || self.reconnect_scheduled.get() {
            return;
        }

        let delay = reconnect_delay(self.connect_failures.get());
        self.reconnect_scheduled.set(true);
        warn!(
            "Proxy session {} will retry connection for device {} in {} seconds",
            self.peer_id(),
            self.device_identity.id(),
            delay.as_secs()
        );

        let session = self.clone();
        task::spawn_local(async move {
            time::sleep(delay).await;
            session.reconnect_scheduled.set(false);
            if session.needs_new_connection() && session.connect().await.is_err() {
                session.schedule_reconnect();
            }
        });
    }

    async fn connect_or_schedule(self: &Rc<Self>) {
        if self.connect().await.is_err() {
            self.schedule_reconnect();
        }
    }

    // Fire-and-forget dial that never blocks the caller (callbacks from connections, timers).
    fn spawn_connect(self: &Rc<Self>) {
        let session = self.clone();
        task::spawn_local(async move {
            session.connect_or_schedule().await;
        });
    }

    async fn connect(self: &Rc<Self>) -> Result<()> {
        self.pending_connects.set(self.pending_connects.get() + 1);

        let addr = self.service_addr;
        debug!(
            "Creating new proxy connection to service {}@{addr} ...",
            self.peer_id()
        );

        let result = connect_tcp(addr).await;
        self.pending_connects.set(self.pending_connects.get() - 1);

        let stream = match result {
            Ok(stream) => stream,
            Err(e) => {
                let failures = self.connect_failures.get() + 1;
                self.connect_failures.set(failures);
                warn!(
                    "Create new proxy connection to service {}@{addr} failed({failures}): {e}",
                    self.peer_id()
                );
                return Err(e.into());
            }
        };

        let cid = self.next_connection_id.get();
        self.next_connection_id.set(cid + 1);
        info!(
            "Created new proxy connection {cid} to service {}@{addr}",
            self.peer_id()
        );

        let handler: Rc<dyn ConnectionHandler> = Rc::new(SessionConnectionHandler {
            session: Rc::downgrade(self),
        });
        let connection = ProxyConnection::new(
            cid,
            stream,
            self.peer_context.clone(),
            self.session_context.clone(),
            handler,
        );

        info!("Connection {} is created.", connection.cid());

        self.connection_map
            .borrow_mut()
            .insert(cid, connection.clone());
        self.connections.borrow_mut().add(cid);

        task::spawn_local(connection.run());

        Ok(())
    }

    pub(crate) async fn connect_upstream(&self) -> Result<TcpStream> {
        debug!("Connecting to the upstream {} ...", self.upstream_addr);
        connect_tcp(self.upstream_addr).await.map_err(Into::into)
    }

    pub(crate) fn on_challenge(
        self: &Rc<Self>,
        connection: &Rc<ProxyConnection>,
        challenge: &[u8],
    ) -> Option<Rc<RefCell<CryptoContext>>> {
        let device_sig = match self.device_identity.sign(challenge) {
            Ok(sig) => sig,
            Err(e) => {
                error!("Session failed to sign the challenge: {e}");
                return None;
            }
        };

        let device_id = self.device_identity.id().clone();
        let connection = connection.clone();
        let connected = self.connected.get();
        if !connected {
            let kp = cryptobox::KeyPair::random();
            let pk = kp.public_key().clone();
            *self.client_session_keypair.borrow_mut() = Some(kp);

            let user_id = self.user_id().clone();
            let name_access = self.cfg.name_access_enabled;

            task::spawn_local(async move {
                let _ = connection
                    .send_auth(user_id, device_id, pk, name_access, device_sig)
                    .await;
            });
        } else {
            let borrowed_kp = self.client_session_keypair.borrow();
            let Some(kp) = borrowed_kp.as_ref() else {
                error!("Session INTERNAL ERROR: inconsistent state - client session keypair not initialized");
                return None;
            };

            let session_pk = kp.public_key().clone();
            task::spawn_local(async move {
                let _ = connection
                    .send_attach(device_id, session_pk, device_sig)
                    .await;
            });
        }
        None
    }

    pub(crate) fn on_authenticated(
        self: &Rc<Self>,
        server_session_pk: &cryptobox::PublicKey,
        max_connections: i32,
        name_access: bool,
        endpoint: &str,
        named_endpoint: Option<&str>,
    ) -> Result<()> {
        let borrowed_kp = self.client_session_keypair.borrow();
        let Some(kp) = borrowed_kp.as_ref() else {
            error!("Session INTERNAL ERROR: inconsistent state - client session keypair not initialized");
            return Err(Error::invalid_state("Session not initialized"));
        };

        self.max_connections.set(max_connections);
        self.name_access.set(name_access);
        //*self.endpoint.borrow_mut() = endpoint.to_string();
        //*self.named_endpoint.borrow_mut() = named_endpoint.map(|s| s.to_string());

        let crypto_box = cryptobox::CryptoBox::try_from((server_session_pk, kp.private_key()))?;
        *self.session_context.borrow_mut() =
            Some(CryptoContext::new(self.peer_id().clone(), crypto_box));
        self.connected.set(true);

        let endpoint = public_endpoint(endpoint, self.service_addr);
        let advertised = named_endpoint.unwrap_or(&endpoint);
        let access_endpoint = with_upstream_scheme(advertised, &self.upstream_endpoint);

        info!("Proxy session {} authenticated, max connections: {max_connections}, endpoint: {}, named endpoint: {}",
            self.peer_id(),
            endpoint,
            named_endpoint.as_deref().unwrap_or("N/A")
        );
        info!(
            "ActiveProxy mapping ready: {access_endpoint} -> {}",
            self.upstream_endpoint
        );

        if self.cfg.announce_peer_enabled {
            if self.cfg.announce_peer_handler.is_none() {
                error!(
                    "Session {} cannot announce upstream peer: no announce handler configured",
                    self.peer_id()
                );
            } else {
                let mut builder = PeerBuilder::new(advertised)
                    .with_key(self.device_identity.signature_key().clone());
                if named_endpoint.is_some() {
                    builder = builder.with_extra(format!("altEndpoint={endpoint}").as_bytes());
                }

                match builder.build() {
                    Ok(peer) => {
                        *self.peer_info.borrow_mut() = Some(peer);
                        self.try_announce_peer();
                    }
                    Err(e) => error!(
                        "Session {} failed to build upstream peer info for announcement: {e}",
                        self.peer_id()
                    ),
                }
            }
        }

        if let Some(listener) = self.connection_status_listener.borrow().as_ref() {
            listener.connected();
        }
        Ok(())
    }

    pub(crate) fn on_connection_opened(&self, _connection: &Rc<ProxyConnection>) {
        self.connect_failures.set(0);
        self.dangling_timestamp.set(SystemTime::UNIX_EPOCH);
    }

    pub(crate) fn on_connection_closed(self: &Rc<Self>, connection: &Rc<ProxyConnection>) {
        let id = connection.cid();
        let was_opened = connection.was_opened();
        self.connections.borrow_mut().remove(id);
        self.connection_map.borrow_mut().remove(&id);

        if self.connections.borrow().is_empty() {
            warn!("Proxy session {} is dangling ...", self.peer_id());
            self.dangling_timestamp.set(SystemTime::now());

            let session = self.clone();
            task::spawn_local(async move {
                time::sleep(Duration::from_millis(STOP_DELAY)).await;
                let dangling = session.dangling_timestamp.get();
                if dangling != SystemTime::UNIX_EPOCH && elapsed_ms!(dangling) >= STOP_DELAY as u128
                {
                    info!(
                        "Proxy session {} disconnected, reset session to reconnect",
                        session.peer_id()
                    );
                    session.reset();
                    if let Some(listener) = session.connection_status_listener.borrow().as_ref() {
                        listener.disconnected();
                    }
                }
            });
        }

        if self.needs_new_connection() {
            if was_opened {
                self.spawn_connect();
            } else {
                self.connect_failures.set(self.connect_failures.get() + 1);
                warn!(
                    "Proxy session {} connection was rejected before authentication; \
                     verify that device {} is admitted to the ActiveProxy service",
                    self.peer_id(),
                    self.device_identity.id()
                );
                self.schedule_reconnect();
            }
        }
    }

    pub(crate) fn on_connection_idle(&self, connection: &Rc<ProxyConnection>) {
        let id = connection.cid();
        let mut registry = self.connections.borrow_mut();
        if registry.mark_idle(id) && registry.in_flight() == 0 {
            self.idle_timestamp.set(SystemTime::now());
        }
    }

    pub(crate) fn on_connection_busy(self: &Rc<Self>, connection: &Rc<ProxyConnection>) {
        let id = connection.cid();
        self.connections.borrow_mut().mark_busy(id);
        self.idle_timestamp.set(SystemTime::UNIX_EPOCH);

        if self.needs_new_connection() {
            self.spawn_connect();
        }
    }

    pub(crate) fn allow(&self, _client_addr: SocketAddr) -> bool {
        true
    }

    // Closes the session: releases the crypto material. Must be called only after `stop()`.
    pub(crate) fn close(&self) {
        assert!(!self.running.get(), "Proxy session is still running");

        *self.connection_status_listener.borrow_mut() = None;
        *self.session_context.borrow_mut() = None;
        *self.client_session_keypair.borrow_mut() = None;

        debug!("Proxy session {} closed", self.peer_id());
    }
}

// Dials with a bounded timeout and disables Nagle so small relayed frames are not delayed.
async fn connect_tcp(addr: SocketAddr) -> std::io::Result<TcpStream> {
    let stream = time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timed out"))??;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

fn reconnect_delay(failures: i32) -> Duration {
    Duration::from_millis(failures.clamp(1, MAX_RECONNECT_FAILURES) as u64 * RECONNECT_BASE_DELAY)
}

fn public_endpoint(endpoint: &str, service_addr: SocketAddr) -> String {
    match endpoint.parse::<SocketAddr>() {
        Ok(endpoint) if endpoint.ip().is_unspecified() => {
            SocketAddr::new(service_addr.ip(), endpoint.port()).to_string()
        }
        _ => endpoint.to_string(),
    }
}

fn with_upstream_scheme(endpoint: &str, upstream_endpoint: &str) -> String {
    if endpoint.contains("://") {
        return endpoint.to_string();
    }

    upstream_endpoint.split_once("://").map_or_else(
        || endpoint.to_string(),
        |(scheme, _)| format!("{scheme}://{endpoint}"),
    )
}

#[cfg(test)]
mod tests {
    use super::{public_endpoint, reconnect_delay, with_upstream_scheme, MAX_RECONNECT_FAILURES};
    use std::{
        net::{IpAddr, Ipv4Addr, SocketAddr},
        time::Duration,
    };

    #[test]
    fn reconnect_delay_is_bounded() {
        assert_eq!(reconnect_delay(0), Duration::from_secs(5));
        assert_eq!(reconnect_delay(3), Duration::from_secs(15));
        assert_eq!(
            reconnect_delay(MAX_RECONNECT_FAILURES + 1),
            Duration::from_secs(60)
        );
    }

    #[test]
    fn unspecified_mapping_uses_service_address() {
        let service = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 9090);

        assert_eq!(
            public_endpoint("0.0.0.0:10000", service),
            "192.0.2.1:10000"
        );
        assert_eq!(
            with_upstream_scheme("192.0.2.1:10000", "http://127.0.0.1:8888"),
            "http://192.0.2.1:10000"
        );
    }
}

struct SessionConnectionHandler {
    session: Weak<ProxySession>,
}

impl ConnectionHandler for SessionConnectionHandler {
    fn challenge(&self, connection: &Rc<ProxyConnection>, challenge: &[u8]) {
        if let Some(session) = self.session.upgrade() {
            session.on_challenge(connection, challenge);
        }
    }

    fn authenticated(
        &self,
        _connection: &Rc<ProxyConnection>,
        server_session_pk: &cryptobox::PublicKey,
        max_connections: i32,
        name_access: bool,
        endpoint: &str,
        named_endpoint: Option<&str>,
    ) -> Option<CryptoContext> {
        if let Some(session) = self.session.upgrade() {
            let _ = session.on_authenticated(
                server_session_pk,
                max_connections,
                name_access,
                endpoint,
                named_endpoint,
            );
        }
        None
    }

    fn open(&self, connection: &Rc<ProxyConnection>) {
        if let Some(session) = self.session.upgrade() {
            session.on_connection_opened(connection);
        }
    }

    fn close(&self, connection: &Rc<ProxyConnection>) {
        if let Some(session) = self.session.upgrade() {
            session.on_connection_closed(connection);
        }
    }

    fn idle(&self, connection: &Rc<ProxyConnection>) {
        if let Some(session) = self.session.upgrade() {
            session.on_connection_idle(connection);
        }
    }

    fn busy(&self, connection: &Rc<ProxyConnection>) {
        if let Some(session) = self.session.upgrade() {
            session.on_connection_busy(connection);
        }
    }

    fn allow(&self, client_addr: SocketAddr) -> bool {
        self.session
            .upgrade()
            .map(|session| session.allow(client_addr))
            .unwrap_or(false)
    }

    fn connect_upstream(&self) -> LocalBoxFuture<'_, Result<TcpStream>> {
        let session = self.session.upgrade();
        Box::pin(async move {
            let session = session.ok_or_else(|| Error::invalid_state("proxy session is gone"))?;
            session.connect_upstream().await
        })
    }
}
