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

use std::{fs, io::ErrorKind, path::Path};

use tokio::sync::OnceCell;

use boson::{
    director::{
        Client as DirectorClient, Error as DirectorError, Options as DirectorOptions,
        UserRegistration,
    },
    messaging::Options as MessagingOptions,
    Id,
};

use crate::testenv;

pub(super) const BOB_YAML: &str = "tests/apitests/messaging/bob.yaml";
pub(super) const ALICE_YAML: &str = "tests/apitests/messaging/alice.yaml";

const DEFAULT_DIRECTOR_SCHEME: &str = "https";
const DEFAULT_DIRECTOR_HOST: &str = "127.0.0.1";
const DEFAULT_DIRECTOR_PORT: u16 = 9000;

const TEST_DEVICE_NAME: &str = "APITestDevice";
const TEST_APP_NAME: &str = "BosonAPITest";

static SETUP: OnceCell<Result<(), String>> = OnceCell::const_new();

/// One-time setup shared by live messaging API tests.
///
/// Ensures the Alice and Bob test users and their configured devices exist on
/// the target super node (creating them via Director PoW self-registration when
/// missing), and clears their local test data directories before the first live
/// test connects.
pub(super) async fn before_all() {
    if let Err(error) = SETUP.get_or_init(prepare_environment).await {
        panic!("Messaging test setup failed: {error}");
    }
}

fn non_empty_env(name: &str) -> Option<String> {
    testenv::var(name).and_then(|value| {
        let trimmed = value.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    })
}

fn director_url() -> String {
    let host = non_empty_env("BOSON_TEST_DIRECTOR_HOST")
        .or_else(|| non_empty_env("BOSON_TEST_MESSAGING_HOST"))
        .unwrap_or_else(|| DEFAULT_DIRECTOR_HOST.to_string());
    let port = non_empty_env("BOSON_TEST_DIRECTOR_PORT")
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(DEFAULT_DIRECTOR_PORT);
    format!("{DEFAULT_DIRECTOR_SCHEME}://{host}:{port}")
}

fn clean_data_dir(path: &Path) -> Result<(), String> {
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!(
            "Failed to clean messaging test data directory '{}': {error}",
            path.display()
        )),
    }
}

async fn ensure_user_and_device(
    director_url: &str,
    node_id: Option<Id>,
    name: &str,
    options: &MessagingOptions,
) -> Result<(), String> {
    let mut director_options = DirectorOptions::new(director_url)
        .map_err(|error| format!("Invalid Director URL '{director_url}': {error}"))?
        .with_user_keypair(options.user_key().clone())
        .with_device_keypair(options.device_key().clone());

    director_options = match node_id {
        Some(node_id) => director_options.with_node_id(node_id),
        None => director_options.with_insecure(true),
    };

    let director = DirectorClient::new(director_options)
        .map_err(|error| format!("Failed to build Director client for {name}: {error}"))?;
    let user_id = options.user_id();
    let device_id = options.device_id();

    let result = match director.get_device(device_id).await {
        Ok(Some(_)) => Ok(()),
        Ok(None) => director
            .register_device(TEST_DEVICE_NAME, TEST_APP_NAME, None)
            .await
            .map_err(|error| {
                format!(
                    "Failed to register device {device_id} for test user {name} ({user_id}) on {director_url}: {error}"
                )
            }),
        Err(DirectorError::Unauthorized(_)) => {
            let registration = UserRegistration::new()
                .with_name(name)
                .with_initial_device(TEST_DEVICE_NAME, TEST_APP_NAME);
            director.register_user(&registration).await.map_err(|error| {
                format!(
                    "Failed to register test user {name} ({user_id}) and initial device {device_id} on {director_url}: {error}"
                )
            })
        }
        Err(error) => Err(format!(
            "Failed to check test user {name} ({user_id}) on {director_url}: {error}"
        )),
    };

    director.close();
    result
}

async fn prepare_environment() -> Result<(), String> {
    testenv::init();

    let alice_options = MessagingOptions::load(ALICE_YAML)
        .map_err(|error| format!("Failed to load '{ALICE_YAML}': {error}"))?;
    let bob_options = MessagingOptions::load(BOB_YAML)
        .map_err(|error| format!("Failed to load '{BOB_YAML}': {error}"))?;

    let url = director_url();
    let node_id = match non_empty_env("BOSON_TEST_DIRECTOR_NODE_ID") {
        Some(value) => Some(value.parse::<Id>().map_err(|error| {
            format!("Invalid BOSON_TEST_DIRECTOR_NODE_ID '{value}': {error}")
        })?),
        None => None,
    };

    for (name, options) in [("Alice", &alice_options), ("Bob", &bob_options)] {
        ensure_user_and_device(&url, node_id, name, options).await?;
    }

    clean_data_dir(alice_options.data_dir())?;
    clean_data_dir(bob_options.data_dir())?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::time::Duration;

    use base64::Engine as _;
    use boson::signature::KeyPair;
    use serde_json::{json, Value};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };

    fn test_messaging_options(data_dir: &Path) -> MessagingOptions {
        let mut builder = MessagingOptions::builder();
        builder.with_peer_id(Id::random());
        builder
            .with_peer_endpoint("mqtt://127.0.0.1:1883")
            .expect("Valid test endpoint");
        builder.with_user_keypair(KeyPair::random());
        builder.with_device_keypair(KeyPair::random());
        builder.with_data_dir(data_dir);
        builder.build().expect("Valid test messaging options")
    }

    async fn read_request(listener: &TcpListener) -> (TcpStream, String) {
        let (mut stream, _) = tokio::time::timeout(Duration::from_secs(10), listener.accept())
            .await
            .expect("Timed out waiting for HTTP request")
            .expect("Failed to accept HTTP connection");
        let mut bytes = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            let read = stream.read(&mut buf).await.unwrap();
            assert_ne!(read, 0, "Connection closed before complete HTTP request");
            bytes.extend_from_slice(&buf[..read]);
            let Some(headers_end) = bytes.windows(4).position(|window| window == b"\r\n\r\n")
            else {
                continue;
            };
            let headers = std::str::from_utf8(&bytes[..headers_end]).unwrap();
            let content_length = headers
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            if bytes.len() >= headers_end + 4 + content_length {
                return (stream, String::from_utf8(bytes).unwrap());
            }
        }
    }

    async fn respond_json(stream: &mut TcpStream, status: &str, body: &Value) {
        let body = serde_json::to_vec(body).unwrap();
        let header = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(header.as_bytes()).await.unwrap();
        stream.write_all(&body).await.unwrap();
        stream.flush().await.unwrap();
    }

    async fn respond_empty(stream: &mut TcpStream, status: &str) {
        let header = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        stream.write_all(header.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
    }

    #[tokio::test]
    async fn test_ensure_user_and_device_skips_when_already_registered() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let node_id = Id::random();
        let options = test_messaging_options(Path::new("/tmp/.testing_setup_noop"));
        let user_id = *options.user_id();
        let device_id = *options.device_id();

        let server = tokio::spawn(async move {
            let (mut stream, req) = read_request(&listener).await;
            assert!(req.starts_with("GET /api/v1/client/id HTTP/1.1"));
            respond_json(&mut stream, "200 OK", &json!({ "id": node_id.to_base58() })).await;

            let (mut stream, req) = read_request(&listener).await;
            assert!(req.starts_with("POST /api/v1/client/auth HTTP/1.1"));
            respond_json(&mut stream, "201 Created", &json!({ "token": "session-jwt" })).await;

            let (mut stream, req) = read_request(&listener).await;
            assert!(req.starts_with(&format!(
                "GET /api/v1/client/devices/{} HTTP/1.1",
                device_id.to_base58()
            )));
            respond_json(
                &mut stream,
                "200 OK",
                &json!({
                    "id": device_id.to_base58(),
                    "userId": user_id.to_base58(),
                    "name": TEST_DEVICE_NAME,
                    "app": TEST_APP_NAME,
                    "createdAt": 1700000000,
                    "updatedAt": 1700000000,
                    "lastSeen": 1700000000,
                }),
            )
            .await;
        });

        ensure_user_and_device(&url, None, "Alice", &options)
            .await
            .expect("Existing user and device should succeed");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_ensure_user_and_device_registers_missing_device() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let node_id = Id::random();
        let options = test_messaging_options(Path::new("/tmp/.testing_setup_device"));
        let device_id = *options.device_id();

        let server = tokio::spawn(async move {
            let (mut stream, req) = read_request(&listener).await;
            assert!(req.starts_with("GET /api/v1/client/id HTTP/1.1"));
            respond_json(&mut stream, "200 OK", &json!({ "id": node_id.to_base58() })).await;

            let (mut stream, req) = read_request(&listener).await;
            assert!(req.starts_with("POST /api/v1/client/auth HTTP/1.1"));
            respond_json(&mut stream, "201 Created", &json!({ "token": "session-jwt" })).await;

            let (mut stream, req) = read_request(&listener).await;
            assert!(req.starts_with(&format!(
                "GET /api/v1/client/devices/{} HTTP/1.1",
                device_id.to_base58()
            )));
            respond_empty(&mut stream, "404 Not Found").await;

            let (mut stream, req) = read_request(&listener).await;
            assert!(req.starts_with("POST /api/v1/client/devices HTTP/1.1"));
            let body: Value = serde_json::from_str(req.split("\r\n\r\n").nth(1).unwrap()).unwrap();
            assert_eq!(body["deviceId"], device_id.to_base58());
            assert_eq!(body["deviceName"], TEST_DEVICE_NAME);
            assert_eq!(body["appName"], TEST_APP_NAME);
            respond_json(&mut stream, "201 Created", &json!({ "token": "device-jwt" })).await;
        });

        ensure_user_and_device(&url, None, "Alice", &options)
            .await
            .expect("Missing device should be registered");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_ensure_user_and_device_registers_missing_user() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let node_id = Id::random();
        let options = test_messaging_options(Path::new("/tmp/.testing_setup_user"));
        let user_id = *options.user_id();
        let device_id = *options.device_id();

        let server = tokio::spawn(async move {
            let (mut stream, req) = read_request(&listener).await;
            assert!(req.starts_with("GET /api/v1/client/id HTTP/1.1"));
            respond_json(&mut stream, "200 OK", &json!({ "id": node_id.to_base58() })).await;

            let (mut stream, req) = read_request(&listener).await;
            assert!(req.starts_with("POST /api/v1/client/auth HTTP/1.1"));
            respond_json(
                &mut stream,
                "401 Unauthorized",
                &json!({ "error": "Unauthorized" }),
            )
            .await;

            let (mut stream, req) = read_request(&listener).await;
            assert!(req.starts_with("GET /api/v1/client/id HTTP/1.1"));
            respond_json(&mut stream, "200 OK", &json!({ "id": node_id.to_base58() })).await;

            let (mut stream, req) = read_request(&listener).await;
            assert!(req.starts_with("GET /api/v1/client/users/challenge HTTP/1.1"));
            respond_json(
                &mut stream,
                "200 OK",
                &json!({
                    "challenge": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([1, 2, 3]),
                    "challengeSig": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([4, 5, 6]),
                    "nonce": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([9; 32]),
                    "n": 6,
                    "k": 2,
                    "effort": 0,
                }),
            )
            .await;

            let (mut stream, req) = read_request(&listener).await;
            assert!(req.starts_with("POST /api/v1/client/usersAndInitialDevice HTTP/1.1"));
            let body: Value = serde_json::from_str(req.split("\r\n\r\n").nth(1).unwrap()).unwrap();
            assert_eq!(body["userId"], user_id.to_base58());
            assert_eq!(body["userName"], "Bob");
            assert_eq!(body["deviceId"], device_id.to_base58());
            assert_eq!(body["deviceName"], TEST_DEVICE_NAME);
            assert_eq!(body["appName"], TEST_APP_NAME);
            assert!(body.get("passphrase").is_none());
            respond_json(&mut stream, "200 OK", &json!({ "token": "registered-jwt" })).await;
        });

        ensure_user_and_device(&url, None, "Bob", &options)
            .await
            .expect("Missing user and initial device should be registered");
        server.await.unwrap();
    }

    #[test]
    fn test_clean_data_dir_removes_existing_and_tolerates_missing() {
        let dir = std::env::temp_dir().join(format!(
            "boson_messaging_setup_test_{}_{:08x}",
            std::process::id(),
            rand::random::<u32>()
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("messaging.db"), b"stale").unwrap();
        assert!(dir.exists());

        clean_data_dir(&dir).expect("Cleaning existing dir should succeed");
        assert!(!dir.exists());

        clean_data_dir(&dir).expect("Cleaning missing dir should succeed");
    }
}
