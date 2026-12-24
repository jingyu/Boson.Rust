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

use std::sync::Arc;

use boson_api::{Id, Identity, LookupOption, Node, NodeErrorKind, Value, signature::KeyPair};

use crate::{HiggsError, HiggsNode, Options};

#[test]
fn a_new_node_uses_the_device_identity_and_lookup_defaults() {
    let device_key = KeyPair::random();
    let device_id = Id::from(device_key.public_key());
    let options = Options::new(
        "https://gateway.example.test",
        Id::random(),
        Id::random(),
        device_key,
    );
    let node = HiggsNode::new(options).unwrap();

    assert_eq!(node.id(), &device_id);
    assert!(!node.is_running());
    assert!(node.gateway_info().is_none());
    assert!(node.node_info().is_none());
    assert_eq!(node.default_lookup_option(), LookupOption::Arbitrary);

    node.set_default_lookup_option(LookupOption::Conservative);
    assert_eq!(node.default_lookup_option(), LookupOption::Conservative);
}

#[test]
fn rejects_invalid_gateway_urls() {
    for url in ["gateway.example.test", "ftp://gateway.example.test"] {
        let options = Options::new(url, Id::random(), Id::random(), KeyPair::random());
        assert!(matches!(
            HiggsNode::new(options),
            Err(HiggsError::InvalidInput(_))
        ));
    }
}

#[test]
fn formats_errors_without_trailing_colon_when_body_is_empty() {
    assert_eq!(
        HiggsError::NotFound(String::new()).to_string(),
        "gateway resource not found"
    );
    assert_eq!(
        HiggsError::NotFound("missing".to_owned()).to_string(),
        "gateway resource not found: missing"
    );
    assert_eq!(
        HiggsError::ServiceBusy {
            message: String::new(),
            retry_after: None,
        }
        .to_string(),
        "gateway service unavailable"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_stopped_node_rejects_network_operations_and_allows_idempotent_stop() {
    let options = Options::new(
        "https://gateway.example.test",
        Id::random(),
        Id::random(),
        KeyPair::random(),
    );
    let node = HiggsNode::new(options).unwrap();
    let target = Id::random();

    assert!(matches!(
        node.find_value(&target, -1, None).await,
        Err(error)
            if error.kind() == NodeErrorKind::NotRunning
                && matches!(error.downcast_ref::<HiggsError>(), Some(HiggsError::NotRunning))
    ));
    assert!(matches!(
        node.find_peer(&target, -1, 0, None).await,
        Err(error)
            if error.kind() == NodeErrorKind::InvalidInput
                && matches!(
                    error.downcast_ref::<HiggsError>(),
                    Some(HiggsError::InvalidInput(_))
                )
    ));
    assert!(matches!(
        node.get_all_values(0, 10).await,
        Err(HiggsError::InvalidInput(_))
    ));
    assert!(matches!(
        node.get_all_peers(1, u64::MAX).await,
        Err(HiggsError::InvalidInput(_))
    ));
    assert!(matches!(
        node.subscribe_value(&target, -1, Box::new(|_: &Value| {})).await,
        Err(error)
            if error.kind() == NodeErrorKind::NotRunning
                && matches!(error.downcast_ref::<HiggsError>(), Some(HiggsError::NotRunning))
    ));
    assert!(node.stop().await.is_ok());
}

#[test]
fn generic_and_dyn_node_and_subscription_futures_are_send() {
    fn spawn_generic<N: Node + 'static>(node: Arc<N>, id: Id) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let _ = node.find_value(&id, -1, None).await;
            if let Ok(sub) = node
                .subscribe_value(&id, -1, Box::new(|_: &Value| {}))
                .await
            {
                sub.cancel().await;
            }
            let _ = node.stop().await;
        })
    }

    fn spawn_dyn(node: Arc<dyn Node>, id: Id) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let _ = node.find_value(&id, -1, None).await;
            if let Ok(sub) = node
                .subscribe_value(&id, -1, Box::new(|_: &Value| {}))
                .await
            {
                sub.cancel().await;
            }
            let _ = node.stop().await;
        })
    }

    let _ = spawn_generic::<HiggsNode>;
    let _ = spawn_dyn;
}
