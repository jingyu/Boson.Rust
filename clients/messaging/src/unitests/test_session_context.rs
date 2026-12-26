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

use std::sync::Arc;

use boson_api::{
    cryptobox::Nonce,
    CryptoIdentity,
    Id,
    Identity,
    Signature,
};
use crate::Error;

use super::{
    ContextKind,
    SessionContext,
    SessionContextFactory,
};

fn context(for_channel: bool, contact_id: Id) -> SessionContext {
    let user = Arc::new(CryptoIdentity::new());
    let session = Arc::new(CryptoIdentity::new());
    if for_channel {
        SessionContext::for_channel(contact_id, user, session)
    } else {
        SessionContext::for_user(contact_id, user, session)
    }
}

#[test]
fn signs_data() {
    for channel in [false, true] {
        let user = Arc::new(CryptoIdentity::new());
        let session = Arc::new(CryptoIdentity::new());
        let contact = CryptoIdentity::new();
        let context = if channel {
            SessionContext::for_channel(
                *contact.id(),
                user.clone(),
                session.clone(),
            )
        } else {
            SessionContext::for_user(
                *contact.id(),
                user.clone(),
                session.clone(),
            )
        };
        assert_eq!(context.id(), session.id());

        let rc = context.sign(b"message");
        assert!(rc.is_ok());
        let signed = rc.unwrap();

        assert_eq!(signed.len(), Signature::BYTES);
        assert!(session.verify(b"message", &signed).unwrap());
        assert!(context.verify(b"message", &signed).unwrap());
        assert!(!user.verify(b"message", &signed).unwrap());
        assert!(!context.verify(b"tampered", &signed).unwrap());
        assert!(!context
            .verify(b"message", &user.sign(b"message").unwrap())
            .unwrap());
        assert!(!context.verify(b"message", &[0; 1]).unwrap());
    }
}

#[test]
fn encrypts_channel_data() {
    for channel in [false, true] {
        let peer = CryptoIdentity::new();
        let context = context(channel, *peer.id());
        for plain in [b"message".as_slice()] {
            let rc = context.encrypt(peer.id(), plain);
            assert!(rc.is_ok());
            let encrypted = rc.unwrap();

            let rc = peer.decrypt(context.id(), &encrypted);
            assert!(rc.is_ok());
            let decrypted = rc.unwrap();
            assert_eq!(decrypted, plain);

            let rc = peer.encrypt(context.id(), plain);
            assert!(rc.is_ok());
            let encrypted = rc.unwrap();

            let rc = context.decrypt(peer.id(), &encrypted);
            assert!(rc.is_ok());
            let decrypted = rc.unwrap();
            assert_eq!(decrypted, plain);
        }

        // An empty plaintext encrypts, but its ciphertext is rejected, as the Java SDK does.
        let encrypted = context.encrypt(peer.id(), b"").unwrap();
        assert!(peer.decrypt(context.id(), &encrypted).is_err());
        let encrypted = peer.encrypt(context.id(), b"").unwrap();
        assert!(context.decrypt(peer.id(), &encrypted).is_err());

        assert!(context.rx_crypto_context.is_none());
        assert!(context.tx_crypto_context.is_none());
    }
}

#[test]
fn encrypts_user_data() {
    let peer = CryptoIdentity::new();
    let context = context(false, *peer.id());
    let mut session_ctxt = context.create_crypto_context(peer.id()).unwrap();
    assert_eq!(session_ctxt.id(), peer.id());

    let mut peer_ctxt = peer.create_crypto_context(context.id()).unwrap();
    let rc = session_ctxt.encrypt(b"outgoing");
    assert!(rc.is_ok());
    let encrypted = rc.unwrap();

    let rc = peer_ctxt.decrypt(&encrypted);
    assert!(rc.is_ok());
    assert_eq!(rc.unwrap(), b"outgoing");

    let rc = peer_ctxt.encrypt(b"incoming");
    assert!(rc.is_ok());
    let encrypted = rc.unwrap();

    let rc = session_ctxt.decrypt(&encrypted);
    assert!(rc.is_ok());
    assert_eq!(rc.unwrap(), b"incoming");

    assert!(context.rx_crypto_context.is_none());
    assert!(context.tx_crypto_context.is_none());
}

#[test]
fn caches_transmit_context() {
    for channel in [false, true] {
        let peer = CryptoIdentity::new();
        let mut context = context(channel, *peer.id());
        assert!(context.tx_crypto_context.is_none());

        let receiver = context
            .session_identity
            .create_crypto_context(context.user_identity.id())
            .unwrap();
        let session_id = *context.id();

        let tx = context.tx_crypto_context().unwrap();
        assert_eq!(tx.id(), &session_id);
        let address = tx as *const _;
        let first = tx.encrypt(b"first").unwrap();
        let tx = context.tx_crypto_context().unwrap();
        assert_eq!(address, tx as *const _);
        let second = tx.encrypt(b"second").unwrap();
        let mut expected_nonce = Nonce::try_from(&first[..Nonce::BYTES]).unwrap();
        expected_nonce.increment();
        assert_eq!(expected_nonce.as_bytes(), &second[..Nonce::BYTES]);
        assert_eq!(receiver.decrypt(&first).unwrap(), b"first");
        assert_eq!(receiver.decrypt(&second).unwrap(), b"second");
        assert!(context.rx_crypto_context.is_none());
    }
}

#[test]
fn caches_receive_context() {
    for channel in [false, true] {
        let contact = CryptoIdentity::new();
        let mut context = context(channel, *contact.id());
        assert!(context.rx_crypto_context.is_none());
        let mut sender = contact.create_crypto_context(context.id()).unwrap();
        let encrypted = sender.encrypt(b"contact message").unwrap();
        let rx = context.rx_crypto_context().unwrap();
        assert_eq!(rx.id(), contact.id());
        assert_eq!(rx.decrypt(&encrypted).unwrap(), b"contact message");
        let address = rx as *const _;
        assert_eq!(
            address,
            context.rx_crypto_context_for(contact.id()).unwrap() as *const _
        );
        if let ContextKind::Channel(members) = &context.kind {
            assert!(members.is_empty());
        }
        assert!(context.tx_crypto_context.is_none());
    }
}

#[test]
fn rejects_other_senders() {
    let contact = CryptoIdentity::new();
    let other = CryptoIdentity::new();
    let mut context = context(false, *contact.id());
    let error = context.rx_crypto_context_for(other.id()).unwrap_err();
    assert!(matches!(error, Error::InvalidInput(_)));
    assert!(context.rx_crypto_context.is_none());
    context.rx_crypto_context_for(contact.id()).unwrap();
    let error = context.rx_crypto_context_for(other.id()).unwrap_err();
    assert!(matches!(error, Error::InvalidInput(_)));
    assert_eq!(context.rx_crypto_context().unwrap().id(), contact.id());
}

#[test]
fn caches_channel_contexts() {
    let contact = CryptoIdentity::new();
    let members = [CryptoIdentity::new(), CryptoIdentity::new()];
    let mut context = context(true, *contact.id());
    let session_id = *context.id();
    for member in &members {
        let mut sender = member.create_crypto_context(&session_id).unwrap();
        let encrypted = sender.encrypt(b"member message").unwrap();
        let rx = context.rx_crypto_context_for(member.id()).unwrap();
        assert_eq!(rx.id(), member.id());
        assert_eq!(rx.decrypt(&encrypted).unwrap(), b"member message");
    }
    assert!(context.rx_crypto_context.is_none());
    context.rx_crypto_context_for(contact.id()).unwrap();
    let cached = match &context.kind {
        ContextKind::Channel(cached) => cached,
        ContextKind::User => panic!("Expected a channel context"),
    };
    assert_eq!(cached.len(), members.len());

    let first = context.rx_crypto_context_for(members[0].id()).unwrap() as *const _;
    assert_eq!(
        first,
        context.rx_crypto_context_for(members[0].id()).unwrap() as *const _
    );
    assert_ne!(
        first,
        context.rx_crypto_context_for(members[1].id()).unwrap() as *const _
    );
}

#[test]
fn test_session_key_changes() {
    use std::{cell::RefCell, rc::Rc};
    use crate::contact::ContactType;
    use crate::internal::{PhotonContact, PhotonConversation};

    let user = Arc::new(CryptoIdentity::new());
    let self_context = Rc::new(RefCell::new(
        user.create_crypto_context(user.id()).unwrap()
    ));
    let factory = SessionContextFactory::new(user.clone(), self_context.clone());

    let contact_with_key = |id: Id| {
        let session = CryptoIdentity::new();
        let raw = session.signature_key().private_key().as_ref().to_vec();
        let encrypted = self_context.borrow_mut().encrypt(&raw).unwrap();
        let mut contact = PhotonContact::new(id, ContactType::Friend, 0);
        contact.set_session_key(Some(encrypted));
        contact
    };

    let friend = *CryptoIdentity::new().id();
    let contact = contact_with_key(friend);
    let mut conversation = PhotonConversation::new(contact.clone());

    let first = conversation.ensure_session_context(&factory).unwrap()
        .tx_crypto_context().unwrap()
        .encrypt(b"one").unwrap();

    // Same stored contact: the cached transmit context keeps its nonce sequence.
    conversation.refresh_contact(contact);
    let second = conversation.ensure_session_context(&factory).unwrap()
        .tx_crypto_context().unwrap()
        .encrypt(b"two").unwrap();
    let mut expected = Nonce::try_from(&first[..Nonce::BYTES]).unwrap();
    expected.increment();
    assert_eq!(expected.as_bytes(), &second[..Nonce::BYTES]);

    // A different session key must rebuild the context.
    conversation.refresh_contact(contact_with_key(friend));
    let third = conversation.ensure_session_context(&factory).unwrap()
        .tx_crypto_context().unwrap()
        .encrypt(b"three").unwrap();
    let mut expected = Nonce::try_from(&second[..Nonce::BYTES]).unwrap();
    expected.increment();
    assert_ne!(expected.as_bytes(), &third[..Nonce::BYTES]);
}
