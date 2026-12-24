// Copyright (c) 2026 -      bosonnetwork.io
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

//! Exercise the HTTP and SSE paths with a local gateway fixture.

use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, SystemTime},
};

use crate::{HiggsError, HiggsNode, Options};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use boson_api::{
    Id, LookupOption, Node, NodeErrorKind, NodeInfo, PeerInfo, SignedBuilder, SubscriptionListener,
    Value, signature::KeyPair,
};
use serde_cbor::Value as Cbor;
use serde_json::{Value as Json, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    time::timeout,
};

const TEST_TIMEOUT: Duration = Duration::from_secs(10);

struct Gateway {
    listener: TcpListener,
    peer_id: Id,
    node_id: Id,
}

impl Gateway {
    async fn new() -> Self {
        Self {
            listener: TcpListener::bind("127.0.0.1:0").await.unwrap(),
            peer_id: Id::from(KeyPair::random().public_key()),
            node_id: Id::from(KeyPair::random().public_key()),
        }
    }

    fn client(&self) -> HiggsNode {
        HiggsNode::new(
            Options::new(
                format!("http://{}/gateway/", self.listener.local_addr().unwrap()),
                self.peer_id,
                self.node_id,
                KeyPair::random(),
            )
            .with_subscription_grace_period(Duration::from_millis(25)),
        )
        .unwrap()
    }

    fn info(&self, peer: Id) -> Json {
        json!({ "peerId": peer, "nodeId": self.node_id, "version": "test" })
    }

    async fn start(&self, node: &dyn Node) {
        let (result, ()) = tokio::join!(node.start(), async {
            self.request("GET", "/gateway/v1/info")
                .await
                .json("200 OK", &self.info(self.peer_id))
                .await;
        });
        result.unwrap();
    }

    async fn request(&self, method: &str, path: &str) -> Request {
        let (stream, _) = timeout(TEST_TIMEOUT, self.listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        assert_eq!(line.trim_end(), format!("{method} {path} HTTP/1.1"));
        let mut headers = HashMap::new();
        loop {
            line.clear();
            assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            let (name, value) = line.split_once(':').unwrap();
            headers.insert(name.to_ascii_lowercase(), value.trim().to_owned());
        }
        assert!(headers["authorization"].starts_with("Bearer "));
        let size = headers
            .get("content-length")
            .map_or(0, |len| len.parse().unwrap());
        let mut body = vec![0; size];
        reader.read_exact(&mut body).await.unwrap();
        Request {
            stream: reader.into_inner(),
            headers,
            body,
        }
    }
}

struct Request {
    stream: TcpStream,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

impl Request {
    fn body(&self) -> Json {
        serde_json::from_slice(&self.body).unwrap()
    }

    fn token_issued_at(&self) -> i128 {
        let token = URL_SAFE_NO_PAD
            .decode(
                self.headers["authorization"]
                    .strip_prefix("Bearer ")
                    .unwrap(),
            )
            .unwrap();
        let Cbor::Array(fields) = serde_cbor::from_slice(&token[1..]).unwrap() else {
            panic!("expected COSE Sign1 array");
        };
        let Cbor::Bytes(payload) = &fields[2] else {
            panic!("expected CWT payload");
        };
        let Cbor::Map(claims) = serde_cbor::from_slice(payload).unwrap() else {
            panic!("expected CWT claims");
        };
        let Cbor::Integer(iat) = claims[&Cbor::Integer(6)] else {
            panic!("expected an issued-at time");
        };
        iat
    }

    async fn respond(mut self, status: &str, headers: &str, body: &str) {
        let response = format!(
            "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n{headers}\r\n{body}",
            body.len()
        );
        self.stream.write_all(response.as_bytes()).await.unwrap();
    }

    async fn json(self, status: &str, body: &Json) {
        self.respond(
            status,
            "Content-Type: application/json\r\n",
            &body.to_string(),
        )
        .await;
    }

    async fn events(mut self, frames: &str) -> TcpStream {
        let head = "HTTP/1.1 200 OK\r\nContent-Type: Text/Event-Stream ; charset=utf-8\r\nConnection: close\r\n\r\n";
        self.stream.write_all(head.as_bytes()).await.unwrap();
        self.stream.write_all(frames.as_bytes()).await.unwrap();
        self.stream
    }
}

fn signed_value(key: &KeyPair, sequence: i32) -> Value {
    SignedBuilder::new(b"gateway value")
        .with_keypair(key)
        .with_sequence_number(sequence)
        .build()
        .unwrap()
}

fn java_value(value: &Value) -> Json {
    let mut json = json!(value);
    json.as_object_mut()
        .unwrap()
        .retain(|_, field| !field.is_null());
    json["seq"] = json!(value.sequence_number());
    json
}

#[tokio::test(flavor = "current_thread")]
async fn lifecycle_and_gateway_operations() {
    timeout(TEST_TIMEOUT, async {
        let gateway = Gateway::new().await;
        let higgs = gateway.client();
        let node = &higgs;
        let owner = KeyPair::random();
        let value = signed_value(&owner, 1);
        let id = value.id();
        let peer = PeerInfo::builder("https://example.test")
            .with_fingerprint(u64::MAX)
            .with_sequence_number(257)
            .with_key(owner.clone())
            .build()
            .unwrap();
        let peer_id = peer.id().to_base58();
        assert!(matches!(higgs.info().await, Err(HiggsError::NotRunning)));

        let (result, ()) = tokio::join!(higgs.start(), async {
            gateway
                .request("GET", "/gateway/v1/info")
                .await
                .json("200 OK", &gateway.info(id))
                .await;
        });
        assert!(matches!(
            result,
            Err(error)
                if error.kind() == NodeErrorKind::Protocol
                    && matches!(
                        error.downcast_ref::<HiggsError>(),
                        Some(HiggsError::GatewayMismatch { .. })
                    )
        ));
        assert!(!node.is_running());

        let (result, ()) = tokio::join!(node.start(), async {
            let first = gateway.request("GET", "/gateway/v1/info").await;
            let iat = first.token_issued_at();
            let date = httpdate::fmt_http_date(SystemTime::now() + Duration::from_secs(300));
            first
                .respond("401 Unauthorized", &format!("Date: {date}\r\n"), "")
                .await;
            let retry = gateway.request("GET", "/gateway/v1/info").await;
            assert!((290..=310).contains(&(retry.token_issued_at() - iat)));
            retry.json("200 OK", &gateway.info(gateway.peer_id)).await;
        });
        result.unwrap();
        assert!(node.is_running());
        assert_eq!(higgs.gateway_info().unwrap().node_id(), &gateway.node_id);
        assert!(node.node_info().is_none());
        assert_eq!(node.version(), "Higgs/1:test");

        node.set_default_lookup_option(LookupOption::Conservative);
        let contact = NodeInfo::new(Id::random(), "192.0.2.42:39001".parse().unwrap());
        let (result, ()) = tokio::join!(
            node.find_node(contact.id(), Some(LookupOption::Arbitrary)),
            async {
                gateway
                    .request(
                        "GET",
                        &format!("/gateway/v1/nodes/{}?mode=arbitrary", contact.id()),
                    )
                    .await
                    .json("200 OK", &json!(contact))
                    .await;
            }
        );
        let found = result.unwrap().unwrap();
        assert_eq!(found.id(), contact.id());
        assert_eq!(found.addresses(), contact.addresses());

        let (result, ()) = tokio::join!(node.find_value(&id, 1, None), async {
            gateway
                .request(
                    "GET",
                    &format!("/gateway/v1/values/{id}?mode=conservative&seq=1"),
                )
                .await
                .json("200 OK", &java_value(&value))
                .await;
        });
        assert_eq!(result.unwrap().unwrap().sequence_number(), 1);

        let (result, ()) = tokio::join!(node.store_value(&value, 0, true), async {
            let request = gateway.request("POST", "/gateway/v1/values").await;
            let body = request.body();
            assert_eq!(body["expectedSequenceNumber"], 0);
            assert_eq!(body["persistent"], true);
            assert_eq!(body["value"], java_value(&value));
            request.json("201 Created", &json!({ "targets": [] })).await;
        });
        result.unwrap();

        let (result, ()) = tokio::join!(node.announce_peer(&peer, -1, false), async {
            let request = gateway.request("POST", "/gateway/v1/peers").await;
            let body = request.body();
            assert_eq!(body["peer"]["f"], -1);
            assert_eq!(body["peer"]["seq"], 257);
            assert!(body.get("expectedSequenceNumber").is_none());
            assert!(body.get("persistent").is_none());
            request.json("201 Created", &json!({ "targets": [] })).await;
        });
        result.unwrap();

        let (result, ()) = tokio::join!(node.get_peer(peer.id(), u64::MAX), async {
            let mut body = json!(peer);
            body["f"] = json!(-1);
            body["seq"] = json!(257);
            gateway
                .request("GET", &format!("/gateway/v1/user/peers/{peer_id}/-1"))
                .await
                .json("200 OK", &body)
                .await;
        });
        assert_eq!(result.unwrap().unwrap().fingerprint(), u64::MAX);

        let (result, ()) = tokio::join!(higgs.get_all_values(2, 5), async {
            gateway
                .request("GET", "/gateway/v1/user/values?page=2&pageSize=5")
                .await
                .respond("404 Not Found", "", "")
                .await;
        });
        let empty = result.unwrap();
        assert_eq!(empty.page(), 2);
        assert!(empty.items().is_empty());

        let max_page = i64::MAX as u64;
        let (result, ()) = tokio::join!(higgs.get_all_values(1, max_page), async {
            gateway
                .request(
                    "GET",
                    &format!("/gateway/v1/user/values?page=1&pageSize={max_page}"),
                )
                .await
                .respond("404 Not Found", "", "")
                .await;
        });
        assert_eq!(result.unwrap().page_size(), max_page);

        let wrong_id = Id::random();
        let (result, ()) = tokio::join!(node.find_value(&wrong_id, -1, None), async {
            gateway
                .request(
                    "GET",
                    &format!("/gateway/v1/values/{wrong_id}?mode=conservative"),
                )
                .await
                .json("200 OK", &java_value(&value))
                .await;
        });
        assert!(matches!(
            result,
            Err(error)
                if error.kind() == NodeErrorKind::Protocol
                    && matches!(
                        error.downcast_ref::<HiggsError>(),
                        Some(HiggsError::Protocol(_))
                    )
        ));

        let (result, ()) = tokio::join!(node.get_peer(peer.id(), 42), async {
            let mut body = json!(peer);
            body["f"] = json!(-1);
            body["seq"] = json!(257);
            gateway
                .request("GET", &format!("/gateway/v1/user/peers/{peer_id}/42"))
                .await
                .json("200 OK", &body)
                .await;
        });
        assert!(matches!(
            result,
            Err(error)
                if error.kind() == NodeErrorKind::Protocol
                    && matches!(
                        error.downcast_ref::<HiggsError>(),
                        Some(HiggsError::Protocol(_))
                    )
        ));

        let peer_path = format!("/gateway/v1/user/peers/{peer_id}/-1");
        for (status, removed) in [("204 No Content", true), ("404 Not Found", false)] {
            let (result, ()) = tokio::join!(higgs.remove_peer(peer.id(), u64::MAX), async {
                gateway
                    .request("DELETE", &peer_path)
                    .await
                    .respond(status, "", "")
                    .await;
            });
            assert_eq!(result.unwrap(), removed);
        }

        let (result, ()) = tokio::join!(higgs.find_value(&id, -1, None), async {
            gateway
                .request("GET", &format!("/gateway/v1/values/{id}?mode=conservative"))
                .await
                .respond("429 Too Many Requests", "Retry-After: 7\r\n", "slow down")
                .await;
        });
        let error = result.unwrap_err();
        assert_eq!(error.kind(), NodeErrorKind::RateLimited);
        let source = error.downcast_ref::<HiggsError>().unwrap();
        assert!(matches!(source, HiggsError::RateLimited { .. }));
        assert_eq!(source.status(), Some(reqwest::StatusCode::TOO_MANY_REQUESTS));
        assert_eq!(source.retry_after(), Some(Duration::from_secs(7)));

        let (result, ()) = tokio::join!(higgs.find_value(&id, -1, None), async {
            gateway
                .request("GET", &format!("/gateway/v1/values/{id}?mode=conservative"))
                .await
                .respond("503 Service Unavailable", "Retry-After: 0\r\n", "")
                .await;
        });
        let error = result.unwrap_err();
        assert_eq!(error.kind(), NodeErrorKind::ServiceBusy);
        let source = error.downcast_ref::<HiggsError>().unwrap();
        assert!(matches!(source, HiggsError::ServiceBusy { .. }));
        assert_eq!(source.retry_after(), None);
        assert_eq!(error.to_string(), "gateway service unavailable");

        node.stop().await.unwrap();
        assert!(!node.is_running());
        node.stop().await.unwrap();
        gateway.start(node).await;
        node.stop().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn reports_subscription_refusal_and_releases_the_stream() {
    timeout(TEST_TIMEOUT, async {
        let gateway = Gateway::new().await;
        let node = gateway.client();
        gateway.start(&node).await;
        let target = Id::random();
        let (result, ()) = tokio::join!(
            node.subscribe_peer(&target, Box::new(|_: &PeerInfo| {})),
            async {
                let request = gateway.request("POST", "/gateway/v1/subscriptions").await;
                assert_eq!(
                    request.body(),
                    json!({ "targets": [{ "kind": "peer", "id": target }] })
                );
                request
                    .json(
                        "200 OK",
                        &json!({ "targets": [{ "accepted": false, "reason": "quota exceeded" }] }),
                    )
                    .await;
            }
        );
        assert!(matches!(
            result,
            Err(error)
                if error.kind() == NodeErrorKind::Forbidden
                    && matches!(
                        error.downcast_ref::<HiggsError>(),
                        Some(HiggsError::Forbidden(reason)) if reason == "quota exceeded"
                    )
        ));

        let (stopped, ()) = tokio::join!(node.stop(), async {
            gateway
                .request("DELETE", "/gateway/v1/subscriptions")
                .await
                .respond("204 No Content", "", "")
                .await;
        });
        stopped.unwrap();
    })
    .await
    .unwrap();
}

async fn register(gateway: &Gateway, target: Id, known_seq: i32) {
    let request = gateway.request("POST", "/gateway/v1/subscriptions").await;
    assert_eq!(
        request.body(),
        json!({ "targets": [{ "id": target, "kind": "value", "knownSequenceNumber": known_seq }] })
    );
    request
        .json("200 OK", &json!({ "targets": [{ "accepted": true }] }))
        .await;
}

fn event(id: usize, name: &str, body: Json) -> String {
    format!("id: {id}\r\nevent: {name}\r\ndata: {body}\r\n\r\n")
}

enum Notification<T> {
    Update(T),
    Status(usize),
}

struct Listener<T>(mpsc::UnboundedSender<Notification<T>>);

impl<T: Clone + Send> SubscriptionListener<T> for Listener<T> {
    fn on_update(&self, record: &T) {
        self.0.send(Notification::Update(record.clone())).unwrap();
    }

    fn on_status_change(&self, subscribed_nodes: usize) {
        self.0.send(Notification::Status(subscribed_nodes)).unwrap();
    }
}

fn listener<T>() -> (Listener<T>, mpsc::UnboundedReceiver<Notification<T>>) {
    let (sender, receiver) = mpsc::unbounded_channel();
    (Listener(sender), receiver)
}

#[tokio::test(flavor = "current_thread")]
async fn sse_shares_targets_recovers_an_expired_stream_and_cleans_up() {
    timeout(TEST_TIMEOUT, async {
        let gateway = Gateway::new().await;
        let node = gateway.client();
        gateway.start(&node).await;
        let owner = KeyPair::random();
        let value = signed_value(&owner, 1);
        let target = value.id();
        let channel = "/gateway/v1/subscriptions/events";
        let (first_listener, mut first_updates) = listener();
        let (result, stream) = tokio::join!(
            node.subscribe_value(&target, -1, Box::new(first_listener)),
            async {
            register(&gateway, target, -1).await;
            let stream = gateway.request("GET", channel).await;
            assert!(!stream.headers.contains_key("last-event-id"));
            let response = "retry: 500\r\n\r\n".to_owned()
                + &event(1, "status", json!({ "kind": "value", "id": target, "subscribedNodes": 3 }))
                + &event(2, "update", json!({ "kind": "value", "id": target, "record": java_value(&value) }));
            stream.events(&response).await
        });
        let first = result.unwrap();
        assert_eq!(first.target(), &target);
        assert!(!first.is_cancelled());
        assert!(matches!(first_updates.recv().await, Some(Notification::Status(3))));
        assert!(matches!(first_updates.recv().await, Some(Notification::Update(v)) if v.sequence_number() == 1));

        let (second_listener, mut second_updates) = listener();
        let second = node
            .subscribe_value(&target, 1, Box::new(second_listener))
            .await
            .unwrap();
        assert!(matches!(second_updates.recv().await, Some(Notification::Status(3))));
        assert_eq!(second.subscribed_nodes(), 3);
        drop(stream);
        assert!(matches!(first_updates.recv().await, Some(Notification::Status(0))));
        assert!(matches!(second_updates.recv().await, Some(Notification::Status(0))));
        drop(first);
        assert!(first_updates.recv().await.is_none());

        let reopened = gateway.request("GET", channel).await;
        assert_eq!(reopened.headers["last-event-id"], "2");
        reopened.respond("404 Not Found", "", "").await;
        register(&gateway, target, 1).await;
        let reader = gateway.request("GET", channel).await;
        assert!(!reader.headers.contains_key("last-event-id"));

        let response = event(1, "status", json!({ "kind": "value", "id": target, "subscribedNodes": 2 }))
            + &event(2, "update", json!({ "kind": "value", "id": target, "record": java_value(&value) }))
            + &event(3, "update", json!({ "kind": "value", "id": target, "record": java_value(&signed_value(&owner, 2)) }));
        let reader = reader.events(&response).await;
        assert!(matches!(
            second_updates.recv().await,
            Some(Notification::Status(2))
        ));
        assert!(matches!(
            second_updates.recv().await,
            Some(Notification::Update(value)) if value.sequence_number() == 2
        ));

        let target_path = format!("/gateway/v1/subscriptions/value/{target}");
        let ((), deletion) = tokio::join!(second.cancel(), gateway.request("DELETE", &target_path));
        assert!(second.is_cancelled());
        assert_eq!(second.subscribed_nodes(), 0);
        assert!(second_updates.recv().await.is_none());
        second.cancel().await;
        deletion.respond("204 No Content", "", "").await;
        gateway.request("DELETE", "/gateway/v1/subscriptions").await
            .respond("204 No Content", "", "").await;
        drop(reader);
        node.stop().await.unwrap();
    }).await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn peer_subscription_ends_when_the_reader_is_replaced() {
    timeout(TEST_TIMEOUT, async {
        let gateway = Gateway::new().await;
        let node = gateway.client();
        gateway.start(&node).await;
        let peer = PeerInfo::builder("https://example.test")
            .with_sequence_number(7)
            .with_fingerprint(u64::MAX)
            .build()
            .unwrap();
        let id = *peer.id();
        let (listener, mut updates) = listener();
        let (subscription, mut reader) = tokio::join!(
            node.subscribe_peer(&id, Box::new(listener)),
            async {
            let request = gateway.request("POST", "/gateway/v1/subscriptions").await;
            assert_eq!(
                request.body(),
                json!({ "targets": [{ "id": id, "kind": "peer" }] })
            );
            request
                .json("200 OK", &json!({ "targets": [{ "accepted": true }] }))
                .await;
            let mut record = json!(peer);
            record["seq"] = json!(7);
            record["f"] = json!(-1);
            let frames = event(
                1,
                "status",
                json!({ "id": id, "kind": "peer", "subscribedNodes": 2 }),
            ) + &event(
                2,
                "update",
                json!({ "id": id, "kind": "peer", "record": record }),
            );
            gateway
                .request("GET", "/gateway/v1/subscriptions/events")
                .await
                .events(&frames)
                .await
        });
        let subscription = subscription.unwrap();
        assert!(matches!(
            updates.recv().await,
            Some(Notification::Status(2))
        ));
        assert!(
            matches!(updates.recv().await, Some(Notification::Update(update)) if update == peer)
        );

        reader
            .write_all(b"event: closing\ndata: {\"reason\":\"replaced\"}\n\n")
            .await
            .unwrap();
        assert!(matches!(
            updates.recv().await,
            Some(Notification::Status(0))
        ));
        assert!(updates.recv().await.is_none());
        assert!(subscription.is_cancelled());
        assert_eq!(subscription.subscribed_nodes(), 0);
        assert!(matches!(
            node.subscribe_peer(&id, Box::new(|_: &PeerInfo| {})).await,
            Err(error)
                if error.kind() == NodeErrorKind::Protocol
                    && matches!(
                        error.downcast_ref::<HiggsError>(),
                        Some(HiggsError::StreamReplaced)
                    )
        ));
        node.stop().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn stop_does_not_block_on_stalled_subscription_requests() {
    timeout(TEST_TIMEOUT, async {
        let gateway = Gateway::new().await;
        let node = Arc::new(gateway.client());
        gateway.start(node.as_ref()).await;
        let target = Id::random();

        let subscribe = tokio::spawn({
            let node = node.clone();
            async move {
                node.subscribe_value(&target, -1, Box::new(|_: &Value| {}))
                    .await
            }
        });
        let _stalled_post = gateway.request("POST", "/gateway/v1/subscriptions").await;

        timeout(Duration::from_secs(1), node.stop())
            .await
            .expect("stop should abort in-flight subscription requests promptly")
            .unwrap();
        assert!(matches!(
            subscribe.await.unwrap(),
            Err(error)
                if error.kind() == NodeErrorKind::NotRunning
                    && matches!(error.downcast_ref::<HiggsError>(), Some(HiggsError::NotRunning))
        ));
    })
    .await
    .unwrap();
}
