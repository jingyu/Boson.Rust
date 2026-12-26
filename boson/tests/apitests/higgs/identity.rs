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

use boson::{
    cryptobox::{CryptoBox, Nonce},
    did::{DHTRegistry, DHTResolver},
    higgs::Options,
    signature::{KeyPair, Signature},
    HiggsNode, Id, Identity, Node,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn device(key: KeyPair) -> Result<HiggsNode> {
    Ok(HiggsNode::new(Options::new(
        "https://gateway.example.test",
        Id::random(),
        Id::random(),
        key,
    ))?)
}

#[test]
fn constructs_identifier_registry_and_resolver_with_higgs_node() -> Result<()> {
    let node = Arc::new(device(KeyPair::random())?);
    let resolver: DHTResolver = DHTResolver::new(node.clone());
    let dyn_node: &Arc<dyn Node> = resolver.node();
    assert_eq!(dyn_node.id(), node.id());
    let registry: DHTRegistry = DHTRegistry::new(node, None);
    let _ = registry.resolver();
    Ok(())
}

#[test]
fn signs_with_the_configured_device_key() -> Result<()> {
    let key = KeyPair::random();
    let peer_id = Id::random();
    let user_id = Id::random();
    let url = "https://gateway.example.test/prefix";
    let options = Options::new(url, peer_id, user_id, key.clone());

    assert_eq!(options.gateway_url(), url);
    assert_eq!(options.gateway_peer_id(), &peer_id);
    assert_eq!(options.user_id(), &user_id);
    assert!(!format!("{options:?}").contains(&key.private_key().to_hexstr()));

    let node = HiggsNode::new(options)?;
    assert_eq!(node.id(), &Id::from(key.public_key()));

    let data = b"Higgs device signature";
    let signature = node.sign(data)?;
    assert!(key.public_key().verify(data, &signature));
    assert!(node.verify(data, &signature)?);
    assert!(!node.verify(b"different message", &signature)?);

    let mut buffer = [0; Signature::BYTES];
    assert_eq!(node.sign_into(data, &mut buffer)?, Signature::BYTES);
    assert_eq!(buffer.as_slice(), signature.as_slice());
    Ok(())
}

#[test]
fn encrypts_between_device_identities() -> Result<()> {
    let sender = device(KeyPair::random())?;
    let recipient = device(KeyPair::random())?;
    let message = b"Higgs device payload";

    let ciphertext = sender.encrypt(recipient.id(), message)?;
    assert_eq!(recipient.decrypt(sender.id(), &ciphertext)?, message);

    let mut plain = vec![0; message.len()];
    let mut prefixed = vec![0; message.len() + Nonce::BYTES + CryptoBox::MAC_BYTES];
    let written = sender.encrypt_into(recipient.id(), message, &mut prefixed)?;
    assert_eq!(written, prefixed.len());
    let written = recipient.decrypt_into(sender.id(), &prefixed, &mut plain)?;
    assert_eq!(&plain[..written], message);

    let nonce = Nonce::random();
    let ciphertext = sender.encrypt_with_nonce(recipient.id(), nonce.as_bytes(), message)?;
    assert_eq!(
        recipient.decrypt_with_nonce(sender.id(), nonce.as_bytes(), &ciphertext)?,
        message
    );

    let nonce = Nonce::random();
    let mut raw = vec![0; message.len() + CryptoBox::MAC_BYTES];
    let written =
        sender.encrypt_with_nonce_into(recipient.id(), nonce.as_bytes(), message, &mut raw)?;
    assert_eq!(written, raw.len());
    let written =
        recipient.decrypt_with_nonce_into(sender.id(), nonce.as_bytes(), &raw, &mut plain)?;
    assert_eq!(&plain[..written], message);

    let mut sending = sender.create_crypto_context(recipient.id())?;
    let receiving = recipient.create_crypto_context(sender.id())?;
    assert_eq!(sending.id(), recipient.id());
    assert_eq!(receiving.id(), sender.id());
    let ciphertext = sending.encrypt(message)?;
    assert_eq!(receiving.decrypt(&ciphertext)?, message);
    Ok(())
}
