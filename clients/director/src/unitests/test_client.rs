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

use crate::{self as director, Client};
use base64::Engine;
use boson_api::{signature::KeyPair, Id};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

// Keep the loopback mock server out of any proxy configured in the environment.
#[allow(unsafe_code)]
fn bypass_proxy() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        // SAFETY: Runs once in unit tests to prevent ambient HTTP proxies from intercepting loopback mocks.
        unsafe {
            std::env::set_var("NO_PROXY", "localhost,127.0.0.1,::1");
            std::env::set_var("no_proxy", "localhost,127.0.0.1,::1");
        }
    });
}

#[test]
fn options_accept_encoded_keys_and_url_replacement() {
    let user = KeyPair::random();
    let device = KeyPair::random();
    let expected_user = Id::from(user.public_key());
    let expected_device = Id::from(device.public_key());

    let options = director::Options::new("https://director.example")
        .unwrap()
        .with_director_url("https://other-director.example")
        .unwrap()
        .with_user_private_key_str(&user.private_key().to_hexstr())
        .unwrap()
        .with_device_private_key_bytes(device.private_key().as_bytes())
        .unwrap();
    let client = Client::new(options).unwrap();

    assert_eq!(
        client.director_url().as_str(),
        "https://other-director.example/api/v1/client/"
    );
    assert_eq!(client.user_id(), Some(&expected_user));
    assert_eq!(client.device_id(), Some(&expected_device));
    assert_eq!(
        client.get_director_url().as_str(),
        client.director_url().as_str()
    );
    assert_eq!(client.get_user_id(), Some(&expected_user));
    assert_eq!(client.get_device_id(), Some(&expected_device));
}

#[tokio::test]
async fn test_register_user() {
    bypass_proxy();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let user_key = KeyPair::random();
    let expected_user_key = user_key.clone();
    let expected_user_id = Id::from(user_key.public_key());
    let node_id = Id::random();
    let server = tokio::spawn(async move {
        let (mut stream, request) = accept_request(&listener).await;
        assert!(request.starts_with("GET /api/v1/client/id HTTP/1.1"));
        respond(&mut stream, &json!({ "id": node_id.to_base58() })).await;

        let (mut stream, request) = accept_request(&listener).await;
        assert!(request.starts_with("GET /api/v1/client/users/challenge HTTP/1.1"));
        respond(
            &mut stream,
            &json!({
                "challenge": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([1, 2, 3]),
                "challengeSig": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([4, 5, 6]),
                "nonce": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7; 32]),
                "n": 6,
                "k": 2,
                "effort": 0,
            }),
        )
        .await;

        let (mut stream, request) = accept_request(&listener).await;
        assert!(request.starts_with("POST /api/v1/client/users HTTP/1.1"));
        let body = request.split("\r\n\r\n").nth(1).unwrap();
        let body: Value = serde_json::from_str(body).unwrap();
        assert_eq!(body["userId"], expected_user_id.to_base58());
        assert_eq!(body["userName"], "Alice");
        assert_eq!(body["email"], "alice@example.com");
        assert_eq!(body["bio"], "Boson user");
        assert_eq!(body["passphrase"], "secret");
        assert_eq!(body["solution"].as_array().unwrap().len(), 4);
        let user_sig = body["userSig"]
            .as_str()
            .filter(|value| !value.is_empty())
            .unwrap();
        let pow_nonce = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(body["powNonce"].as_str().unwrap())
            .unwrap();
        let mut signing_message = Vec::new();
        signing_message.extend_from_slice(node_id.as_bytes());
        signing_message.extend_from_slice(expected_user_key.public_key().as_bytes());
        signing_message.extend_from_slice(&[7; 32]);
        signing_message.extend_from_slice(&pow_nonce);
        signing_message.extend_from_slice(&0u32.to_be_bytes());
        assert!(expected_user_key.public_key().verify(
            &signing_message,
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(user_sig)
                .unwrap(),
        ));
        respond(&mut stream, &json!({ "token": "new-access-token" })).await;

        let (mut stream, request) = accept_request(&listener).await;
        assert!(request.starts_with("GET /api/v1/client/devices HTTP/1.1"));
        assert!(request.contains("authorization: Bearer new-access-token"));
        respond(&mut stream, &json!([])).await;
    });

    let registration = director::UserRegistration::new()
        .with_name("Alice")
        .with_email("alice@example.com")
        .with_bio("Boson user")
        .with_passphrase("secret");
    let options = director::Options::new(format!("http://{address}"))
        .unwrap()
        .with_user_id(expected_user_id)
        .with_user_private_key(user_key.private_key().clone());
    let client = Client::new(options).unwrap();
    client.register_user(&registration).await.unwrap();
    assert!(client.list_devices().await.unwrap().is_empty());
    server.await.unwrap();
}

#[tokio::test]
async fn test_register_device() {
    bypass_proxy();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let user_key = KeyPair::random();
    let device_key = KeyPair::random();
    let node_id = Id::random();
    let expected_device_id = Id::from(device_key.public_key());
    let user_pk = user_key.public_key().clone();
    let device_pk = device_key.public_key().clone();
    let server = tokio::spawn(async move {
        let (mut stream, request) = accept_request(&listener).await;
        assert!(request.starts_with("GET /api/v1/client/id HTTP/1.1"));
        respond(&mut stream, &json!({ "id": node_id.to_base58() })).await;

        let (mut stream, request) = accept_request(&listener).await;
        assert!(request.starts_with("POST /api/v1/client/auth HTTP/1.1"));
        assert!(request
            .lines()
            .any(|line| line.starts_with("authorization: Bearer ")));
        respond(&mut stream, &json!({ "token": "device-test-token" })).await;

        let (mut stream, request) = accept_request(&listener).await;
        assert!(
            request.starts_with("POST /api/v1/client/devices HTTP/1.1"),
            "Expected path to start with /api/v1/client/devices, but got: {}",
            request.lines().next().unwrap_or_default()
        );
        assert!(request
            .lines()
            .any(|line| line == "authorization: Bearer device-test-token"));

        let body: Value = serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(body["deviceId"], expected_device_id.to_base58());
        assert_eq!(body["deviceName"], "Laptop");
        assert_eq!(body["appName"], "BosonApp");

        let nonce = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(
                body["nonce"]
                    .as_str()
                    .expect("nonce must be a base64 string"),
            )
            .unwrap();
        assert_eq!(nonce.len(), 32);
        let device_sig = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(
                body["deviceSig"]
                    .as_str()
                    .expect("deviceSig must be a base64 string"),
            )
            .unwrap();
        assert!(device_pk.verify(&nonce, &device_sig));

        let user_sig = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(
                body["userSig"]
                    .as_str()
                    .expect("userSig must be a base64 string"),
            )
            .unwrap();
        let mut authorization = expected_device_id.as_bytes().to_vec();
        authorization.extend_from_slice(&nonce);
        assert!(user_pk.verify(&authorization, &user_sig));

        respond(&mut stream, &json!({})).await;
    });

    let options = director::Options::new(format!("http://{address}"))
        .unwrap()
        .with_user_id(Id::from(user_key.public_key()))
        .with_user_private_key(user_key.private_key().clone())
        .with_device_private_key(device_key.private_key().clone());
    let client = Client::new(options).unwrap();

    client
        .register_device("Laptop", "BosonApp", None)
        .await
        .unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn test_url_prefix_dedup() {
    let user_key = KeyPair::random();
    let client1 = Client::new(
        director::Options::new("https://director.example.com")
            .unwrap()
            .with_user_id(Id::from(user_key.public_key()))
            .with_user_private_key(user_key.private_key().clone()),
    )
    .unwrap();
    assert_eq!(
        client1.director_url().as_str(),
        "https://director.example.com/api/v1/client/"
    );

    let client2 = Client::new(
        director::Options::new("https://director.example.com/api/v1/client")
            .unwrap()
            .with_user_id(Id::from(user_key.public_key()))
            .with_user_private_key(user_key.private_key().clone()),
    )
    .unwrap();
    assert_eq!(
        client2.director_url().as_str(),
        "https://director.example.com/api/v1/client/"
    );

    let client3 = Client::new(
        director::Options::new("https://director.example.com/api/v1/client/")
            .unwrap()
            .with_user_id(Id::from(user_key.public_key()))
            .with_user_private_key(user_key.private_key().clone()),
    )
    .unwrap();
    assert_eq!(
        client3.director_url().as_str(),
        "https://director.example.com/api/v1/client/"
    );
}

#[tokio::test]
async fn test_client_close_state() {
    let options = director::Options::new("https://director.example.com").unwrap();
    let client = Client::new(options).unwrap();

    assert!(!client.is_closed());
    client.close();
    assert!(client.is_closed());

    let result = client.fetch_node_id().await;
    assert!(result.is_err());
    assert!(result
        .unwrap_err()
        .downcast_ref::<boson_api::errors::StateError>()
        .is_some());
}

#[tokio::test]
async fn test_get_avatar() {
    bypass_proxy();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let user_key = KeyPair::random();
    let node_id = Id::random();
    let server = tokio::spawn(async move {
        let (mut stream, request) = accept_request(&listener).await;
        assert!(request.starts_with("GET /api/v1/client/id HTTP/1.1"));
        respond(&mut stream, &json!({ "id": node_id.to_base58() })).await;

        let (mut stream, request) = accept_request(&listener).await;
        assert!(request.starts_with("POST /api/v1/client/auth HTTP/1.1"));
        assert!(request
            .lines()
            .any(|line| line.starts_with("authorization: Bearer ")));
        respond(&mut stream, &json!({ "token": "avatar-token" })).await;

        let (mut stream, request) = accept_request(&listener).await;
        assert!(request.starts_with("GET /api/v1/client/avatar HTTP/1.1"));
        assert!(request
            .lines()
            .any(|line| line == "authorization: Bearer avatar-token"));
        stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
    });

    let options = director::Options::new(format!("http://{address}"))
        .unwrap()
        .with_user_id(Id::from(user_key.public_key()))
        .with_user_private_key(user_key.private_key().clone());
    let client = Client::new(options).unwrap();

    let avatar = client.get_avatar().await.unwrap();
    assert!(avatar.is_none());
    server.await.unwrap();
}

#[tokio::test]
async fn test_parse_error_message() {
    bypass_proxy();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let user_key = KeyPair::random();
    let node_id = Id::random();
    let server = tokio::spawn(async move {
        let (mut stream, request) = accept_request(&listener).await;
        assert!(request.starts_with("GET /api/v1/client/id HTTP/1.1"));
        respond(&mut stream, &json!({ "id": node_id.to_base58() })).await;

        let (mut stream, request) = accept_request(&listener).await;
        assert!(request.starts_with("POST /api/v1/client/auth HTTP/1.1"));
        assert!(request
            .lines()
            .any(|line| line.starts_with("authorization: Bearer ")));
        let err_body =
            serde_json::to_vec(&json!({ "error": "Invalid signature credentials" })).unwrap();
        stream
            .write_all(
                format!(
                    "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    err_body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        stream.write_all(&err_body).await.unwrap();
    });

    let options = director::Options::new(format!("http://{address}"))
        .unwrap()
        .with_user_id(Id::from(user_key.public_key()))
        .with_user_private_key(user_key.private_key().clone());
    let client = Client::new(options).unwrap();

    let result = client.get_profile().await;
    let err = result.unwrap_err();
    assert!(err.to_string().contains("Invalid signature credentials"));
    assert!(!err.to_string().contains("{\"error\":"));
    server.await.unwrap();
}

#[tokio::test]
async fn test_update_profile_conditional_revision() {
    bypass_proxy();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let user_key = KeyPair::random();
    let node_id = Id::random();
    let server = tokio::spawn(async move {
        let (mut stream, request) = accept_request(&listener).await;
        assert!(request.starts_with("GET /api/v1/client/id HTTP/1.1"));
        respond(&mut stream, &json!({ "id": node_id.to_base58() })).await;

        let (mut stream, request) = accept_request(&listener).await;
        assert!(request.starts_with("POST /api/v1/client/auth HTTP/1.1"));
        respond(&mut stream, &json!({ "token": "profile-token" })).await;

        let (mut stream, request) = accept_request(&listener).await;
        assert!(request.starts_with("PUT /api/v1/client/profile HTTP/1.1"));
        assert!(
            request.to_ascii_lowercase().contains("if-match: \"7\""),
            "missing conditional revision: {request}"
        );
        let body: Value = serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(body["name"], "Bob");
        respond(&mut stream, &json!({ "profileRevision": 8 })).await;
    });

    let options = director::Options::new(format!("http://{address}"))
        .unwrap()
        .with_user_id(Id::from(user_key.public_key()))
        .with_user_private_key(user_key.private_key().clone());
    let client = Client::new(options).unwrap();
    let revision = client
        .update_profile(
            &director::ProfileUpdate::new()
                .name(Some("Bob".into()))
                .if_revision(7),
            None,
        )
        .await
        .unwrap();
    assert_eq!(revision, 8);
    server.await.unwrap();
}

#[tokio::test]
async fn test_device_registration_approval_with_pairing_code() {
    bypass_proxy();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let user_key = KeyPair::random();
    let node_id = Id::random();
    let pending_device = Id::random();
    let nonce = [9u8; 32];
    let nonce_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(nonce);
    let sealing = boson_api::cryptobox::KeyPair::random();
    let pairing_text = format!(
        "boson:pair:1:reg-1:{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sealing.public_key().as_bytes())
    );
    let server = tokio::spawn(async move {
        let (mut stream, request) = accept_request(&listener).await;
        assert!(request.starts_with("GET /api/v1/client/id HTTP/1.1"));
        respond(&mut stream, &json!({ "id": node_id.to_base58() })).await;

        let (mut stream, request) = accept_request(&listener).await;
        assert!(request.starts_with("POST /api/v1/client/auth HTTP/1.1"));
        respond(&mut stream, &json!({ "token": "approval-token" })).await;

        let (mut stream, request) = accept_request(&listener).await;
        assert!(request.starts_with("GET /api/v1/client/devices/registrations/reg-1 HTTP/1.1"));
        respond(
            &mut stream,
            &json!({
                "deviceId": pending_device.to_base58(),
                "deviceName": "Phone",
                "appName": "Photon",
                "kind": "app",
                "wantsUserKey": true,
                "nonce": nonce_b64,
                "createdAt": 1,
                "expiresAt": 2,
            }),
        )
        .await;

        // approve_device_registration reads the pending request again before PATCHing.
        let (mut stream, request) = accept_request(&listener).await;
        assert!(request.starts_with("GET /api/v1/client/devices/registrations/reg-1 HTTP/1.1"));
        respond(
            &mut stream,
            &json!({
                "deviceId": pending_device.to_base58(),
                "deviceName": "Phone",
                "appName": "Photon",
                "kind": "app",
                "wantsUserKey": true,
                "nonce": nonce_b64,
                "createdAt": 1,
                "expiresAt": 2,
            }),
        )
        .await;

        let (mut stream, request) = accept_request(&listener).await;
        assert!(request.starts_with("PATCH /api/v1/client/devices/registrations/reg-1 HTTP/1.1"));
        let body: Value = serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(body["approved"], true);
        assert!(body["userPrivateKey"].as_str().is_some());
        respond(&mut stream, &json!({})).await;
    });

    let options = director::Options::new(format!("http://{address}"))
        .unwrap()
        .with_user_id(Id::from(user_key.public_key()))
        .with_user_private_key(user_key.private_key().clone());
    let client = Client::new(options).unwrap();
    let code = director::PairingCode::parse(&pairing_text).unwrap();
    let pending = client
        .get_device_registration_by_code(&code)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pending.device_id(), &pending_device);
    assert!(pending.wants_user_key());
    client
        .approve_device_registration_by_code(&code, None, false)
        .await
        .unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn test_oauth_session_bind_and_refresh() {
    bypass_proxy();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let user_key = KeyPair::random();
    let user_id = Id::from(user_key.public_key());
    let user_public_key = user_key.public_key().clone();
    let session_id = Id::random();
    let server = tokio::spawn(async move {
        let (mut stream, request) = accept_request(&listener).await;
        assert!(request.starts_with("GET /api/v1/auth/me HTTP/1.1"));
        assert!(request
            .lines()
            .any(|line| line == "authorization: Bearer initial-token"));
        respond(
            &mut stream,
            &json!({
                "sessionId": session_id.to_base58(),
                "provider": "github",
                "emailVerified": true,
                "admin": false,
                "createdAt": 1,
            }),
        )
        .await;

        let (mut stream, request) = accept_request(&listener).await;
        assert!(request.starts_with("GET /api/v1/auth/user-identity/nonce HTTP/1.1"));
        respond(
            &mut stream,
            &json!({ "nonce": bs58::encode([3u8; 32]).into_string() }),
        )
        .await;

        let (mut stream, request) = accept_request(&listener).await;
        assert!(request.starts_with("PUT /api/v1/auth/user-identity HTTP/1.1"));
        let body: Value = serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        let public_key = bs58::decode(body["publicKey"].as_str().unwrap())
            .into_vec()
            .unwrap();
        let signature = bs58::decode(body["signature"].as_str().unwrap())
            .into_vec()
            .unwrap();
        assert_eq!(public_key, user_public_key.as_bytes());
        assert!(user_public_key.verify(&[3u8; 32], &signature));
        respond(
            &mut stream,
            &json!({ "userId": user_id.to_base58(), "token": "bound-token" }),
        )
        .await;

        let (mut stream, request) = accept_request(&listener).await;
        assert!(request.starts_with("POST /api/v1/auth/refresh HTTP/1.1"));
        assert!(request
            .lines()
            .any(|line| line == "authorization: Bearer bound-token"));
        respond(&mut stream, &json!({ "token": "refreshed-token" })).await;
    });

    let options = director::OAuthOptions::new(format!("http://{address}"))
        .unwrap()
        .with_session_token("initial-token");
    let client = director::OAuthClient::new(options).unwrap();
    let session = client.get_session().await.unwrap();
    assert_eq!(session.session_id(), &session_id);
    assert_eq!(session.provider(), Some("github"));
    assert!(session.is_email_verified());
    let bound = client.bind_user_identity(&user_key, None).await.unwrap();
    assert_eq!(bound, user_id);
    assert_eq!(client.get_session_token(), "bound-token");
    let refreshed = client.refresh().await.unwrap();
    assert_eq!(refreshed, "refreshed-token");
    assert_eq!(client.get_session_token(), "refreshed-token");
    server.await.unwrap();
}

#[tokio::test]
async fn test_recovery_security_public_profile_and_user_avatar() {
    bypass_proxy();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let user_key = KeyPair::random();
    let node_id = Id::random();
    let other_user = Id::random();
    let server = tokio::spawn(async move {
        let (mut stream, request) = accept_request(&listener).await;
        assert!(request.starts_with("GET /api/v1/client/id HTTP/1.1"));
        respond(&mut stream, &json!({ "id": node_id.to_base58() })).await;

        let (mut stream, request) = accept_request(&listener).await;
        assert!(request.starts_with("POST /api/v1/client/auth HTTP/1.1"));
        respond(&mut stream, &json!({ "token": "methods-token" })).await;

        let (mut stream, request) = accept_request(&listener).await;
        assert!(request.starts_with("GET /api/v1/client/me HTTP/1.1"));
        respond(
            &mut stream,
            &json!({ "recoveryMethods": { "oauth": 1, "passkeys": 2, "recoveryCodes": 3 } }),
        )
        .await;

        let (mut stream, request) = accept_request(&listener).await;
        assert!(request.starts_with("GET /api/v1/client/security/events?limit=5 HTTP/1.1"));
        respond(
            &mut stream,
            &json!([
                { "kind": "device_added", "method": "pair", "at": 123, "address": "192.0.2.1" },
                { "kind": "passphrase_changed", "at": 124 }
            ]),
        )
        .await;

        let (mut stream, request) = accept_request(&listener).await;
        assert!(request.starts_with(&format!(
            "GET /api/v1/client/profile/{} HTTP/1.1",
            other_user.to_base58()
        )));
        respond(
            &mut stream,
            &json!({
                "id": other_user.to_base58(),
                "name": "Alice",
                "bio": "Hello",
                "homeNode": node_id.to_base58()
            }),
        )
        .await;

        let (mut stream, request) = accept_request(&listener).await;
        assert!(request.starts_with(&format!(
            "GET /api/v1/client/avatar/{} HTTP/1.1",
            other_user.to_base58()
        )));
        let body = b"PNGDATA";
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nETag: \"abc\"\r\nLast-Modified: Wed, 21 Oct 2015 07:28:00 GMT\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        stream.write_all(body).await.unwrap();
    });

    let options = director::Options::new(format!("http://{address}"))
        .unwrap()
        .with_user_id(Id::from(user_key.public_key()))
        .with_user_private_key(user_key.private_key().clone());
    let client = Client::new(options).unwrap();
    let methods = client.get_recovery_methods().await.unwrap();
    assert!(methods.any());
    assert_eq!(methods.oauth(), 1);
    assert_eq!(methods.passkeys(), 2);
    assert_eq!(methods.recovery_codes(), 3);

    let events = client.list_security_events_limit(5).await.unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].kind(), "device_added");
    assert_eq!(events[0].method(), "pair");
    assert_eq!(events[0].at(), 123);
    assert_eq!(events[0].address(), Some("192.0.2.1"));
    assert_eq!(events[1].method(), "");

    let profile = client.get_user_profile(&other_user).await.unwrap().unwrap();
    assert_eq!(profile.id(), &other_user);
    assert_eq!(profile.name(), Some("Alice"));
    assert_eq!(profile.home_node(), Some(&node_id));

    let avatar = client.get_user_avatar(&other_user).await.unwrap().unwrap();
    assert_eq!(avatar.content_type(), "image/png");
    assert_eq!(avatar.data(), b"PNGDATA");
    assert_eq!(avatar.e_tag(), Some("\"abc\""));
    assert_eq!(
        avatar.last_modified(),
        Some("Wed, 21 Oct 2015 07:28:00 GMT")
    );
    assert!(avatar.has_validators());
    server.await.unwrap();
}

#[test]
fn subscription_order_payment_and_federation_models_parse() {
    let user_id = Id::random();
    let node_id = Id::random();
    let order: director::SubscriptionOrder = serde_json::from_value(json!({
        "subscription": {
            "id": 7,
            "userId": user_id.to_base58(),
            "planId": 2,
            "planName": "Pro",
            "status": "active",
            "startDate": 100,
            "endDate": 200,
            "createdAt": 50,
            "updatedAt": 60
        },
        "payment": {
            "id": 9,
            "userId": user_id.to_base58(),
            "subscriptionId": 7,
            "intent": "subscription",
            "billingCycles": 1,
            "oldPlanId": 0,
            "newPlanId": 2,
            "amount": 5.0,
            "currency": "USD",
            "status": "unpaid",
            "paymentMethod": "crypto",
            "gateway": "gw",
            "gatewayPaymentId": "gpid",
            "gatewayStatus": "pending",
            "confirmedAt": 0,
            "expiredAt": 0,
            "createdAt": 70,
            "updatedAt": 80
        }
    }))
    .unwrap();
    assert_eq!(order.subscription().id(), 7);
    assert_eq!(order.payment().id(), 9);
    assert_eq!(order.payment().payment_method(), Some("crypto"));
    assert_eq!(order.payment().gateway(), Some("gw"));
    assert_eq!(order.payment().gateway_payment_id(), Some("gpid"));
    assert_eq!(order.payment().gateway_status(), Some("pending"));
    assert_eq!(
        order.payment().intent_enum(),
        Some(director::PaymentIntent::Subscription)
    );
    assert_eq!(
        order.payment().status_enum(),
        Some(director::PaymentStatus::Unpaid)
    );

    let node: director::FederatedNode = serde_json::from_value(json!({
        "nodeId": node_id.to_base58(),
        "state": "active",
        "origin": "admin",
        "admission": "ACTIVE",
        "reach": "ACTIVE",
        "createdAt": 1,
        "updatedAt": 2
    }))
    .unwrap();
    assert_eq!(node.id(), &node_id);
    assert_eq!(node.state(), Some(director::FederatedNodeState::Active));
    assert_eq!(node.admission(), Some(director::AdmissionReason::Active));
    assert!(node.is_admitted());

    let proposal: director::FederationProposal = serde_json::from_value(json!({
        "id": 4,
        "nodeId": node_id.to_base58(),
        "role": "offer",
        "status": "pending",
        "note": "hi",
        "createdAt": 1,
        "updatedAt": 2,
        "answeredAt": 0
    }))
    .unwrap();
    assert_eq!(proposal.role(), Some(director::FederationRole::Offer));
    assert_eq!(proposal.status(), Some(director::FederationStatus::Pending));
    assert!(proposal.is_pending());
}

async fn accept_request(listener: &TcpListener) -> (TcpStream, String) {
    let (mut stream, _) = listener.accept().await.unwrap();
    let mut request = Vec::new();
    loop {
        let mut buffer = [0; 1024];
        let read = stream.read(&mut buffer).await.unwrap();
        request.extend_from_slice(&buffer[..read]);
        let Some(headers_end) = request.windows(4).position(|window| window == b"\r\n\r\n") else {
            continue;
        };
        let headers = std::str::from_utf8(&request[..headers_end]).unwrap();
        let content_length = headers
            .lines()
            .find_map(|line| line.strip_prefix("content-length:"))
            .or_else(|| {
                headers
                    .lines()
                    .find_map(|line| line.strip_prefix("Content-Length:"))
            })
            .map(|value| value.trim().parse::<usize>().unwrap())
            .unwrap_or_default();
        if request.len() >= headers_end + 4 + content_length {
            return (stream, String::from_utf8(request).unwrap());
        }
    }
}

async fn respond(stream: &mut TcpStream, body: &Value) {
    let body = serde_json::to_vec(body).unwrap();
    stream
        .write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    stream.write_all(&body).await.unwrap();
}
