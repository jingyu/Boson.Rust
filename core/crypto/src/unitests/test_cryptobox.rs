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

// Ported from Boson.Native, adapted to this crate's API, plus sealed boxes.

use std::collections::HashSet;

use crate::{
    cryptobox::{self, CryptoBox, KeyPair, Nonce, PrivateKey, PublicKey},
    signature, Error,
};

#[test]
fn precomputed_roundtrip() {
    let alice = KeyPair::random();
    let bob = KeyPair::random();
    let nonce = Nonce::random();

    let a2b = CryptoBox::try_from((bob.public_key(), alice.private_key())).unwrap();
    let b2a = CryptoBox::try_from((alice.public_key(), bob.private_key())).unwrap();

    let cipher = a2b.encrypt(b"hello bob", &nonce).unwrap();
    assert_eq!(b2a.decrypt(&cipher, &nonce).unwrap(), b"hello bob");
    let zero = Nonce::zero();
    assert!(b2a.decrypt(&cipher, &zero).is_err());
    assert_eq!(a2b.as_bytes().len(), CryptoBox::SYMMETRIC_KEY_BYTES);
    assert_eq!(CryptoBox::KEY_BYTES, CryptoBox::SYMMETRIC_KEY_BYTES);
}

#[test]
fn one_shot_matches_precomputed() {
    let alice = KeyPair::random();
    let bob = KeyPair::random();
    let nonce = Nonce::random();

    let cipher =
        cryptobox::encrypt(b"msg", &nonce, bob.public_key(), alice.private_key()).unwrap();
    let plain =
        cryptobox::decrypt(&cipher, &nonce, alice.public_key(), bob.private_key()).unwrap();
    assert_eq!(plain, b"msg");

    let b2a = CryptoBox::try_from((alice.public_key(), bob.private_key())).unwrap();
    assert_eq!(b2a.decrypt(&cipher, &nonce).unwrap(), b"msg");
}

#[test]
fn sealed_box_roundtrip() {
    let bob = KeyPair::random();
    let cipher = CryptoBox::encrypt_sealed(b"anon", bob.public_key()).unwrap();
    assert_eq!(cipher.len(), b"anon".len() + CryptoBox::SEAL_BYTES);
    let plain =
        CryptoBox::decrypt_sealed(&cipher, bob.public_key(), bob.private_key()).unwrap();
    assert_eq!(plain, b"anon");

    let eve = KeyPair::random();
    assert!(CryptoBox::decrypt_sealed(&cipher, eve.public_key(), eve.private_key()).is_err());
    assert!(
        CryptoBox::decrypt_sealed(&cipher[..10], bob.public_key(), bob.private_key()).is_err()
    );
}

#[test]
fn sealed_box_into_buffers() {
    let bob = KeyPair::random();
    let mut cipher = [0u8; 4 + CryptoBox::SEAL_BYTES];
    assert_eq!(
        CryptoBox::encrypt_sealed_into(b"anon", &mut cipher, bob.public_key()).unwrap(),
        cipher.len()
    );
    let mut plain = [0u8; 4];
    assert_eq!(
        CryptoBox::decrypt_sealed_into(&cipher, &mut plain, bob.public_key(), bob.private_key())
            .unwrap(),
        4
    );
    assert_eq!(&plain, b"anon");

    let mut short = [0u8; 10];
    assert_eq!(
        CryptoBox::encrypt_sealed_into(b"anon", &mut short, bob.public_key()),
        Err(Error::BufferTooSmall {
            required: 4 + CryptoBox::SEAL_BYTES,
            actual: 10,
        })
    );
    assert_eq!(
        CryptoBox::decrypt_sealed_into(&cipher, &mut [0u8; 3], bob.public_key(), bob.private_key()),
        Err(Error::BufferTooSmall {
            required: 4,
            actual: 3,
        })
    );
}

#[test]
fn secrets_are_redacted() {
    let kp = KeyPair::random();
    assert_eq!(format!("{}", kp.private_key()), "<redacted>");
    assert_eq!(
        format!("{:?}", kp.private_key()),
        "CryptoBox::PrivateKey(<redacted>)"
    );
    assert!(format!("{:?}", kp).contains("CryptoBox::PrivateKey(<redacted>)"));
    let shared = CryptoBox::try_from((kp.public_key(), kp.private_key())).unwrap();
    assert_eq!(format!("{:?}", shared), "CryptoBox(<redacted>)");
}

#[test]
fn ed25519_to_curve25519_agrees_both_sides() {
    // Encryption between two identities using keys converted from Ed25519 must round-trip,
    // exercising both the public and the private key conversion.
    let alice = KeyPair::from(&signature::KeyPair::random());
    let bob = KeyPair::from(&signature::KeyPair::random());
    let nonce = Nonce::random();

    let cipher =
        cryptobox::encrypt(b"x25519", &nonce, bob.public_key(), alice.private_key()).unwrap();
    let plain =
        cryptobox::decrypt(&cipher, &nonce, alice.public_key(), bob.private_key()).unwrap();
    assert_eq!(plain, b"x25519");
}

#[test]
fn nonce_increment_is_little_endian() {
    let mut n = Nonce::zero();
    n.increment().increment();
    let mut expected = [0u8; Nonce::BYTES];
    expected[0] = 2;
    assert_eq!(n.as_bytes(), &expected);

    let mut wrap = [0u8; Nonce::BYTES];
    wrap[0] = 0xff;
    let mut n2 = Nonce::try_from(wrap.as_slice()).unwrap();
    n2.increment();
    let mut expected2 = [0u8; Nonce::BYTES];
    expected2[1] = 1;
    assert_eq!(n2.as_bytes(), &expected2);
}

#[test]
fn public_key_derivation_and_seed_match() {
    let seed = [9u8; KeyPair::SEED_BYTES];
    let kp = KeyPair::try_from_seed(&seed).unwrap();
    let sk = PrivateKey::from_seed(&seed).unwrap();
    assert_eq!(kp.private_key(), &sk);

    let kp2 = KeyPair::try_from(kp.private_key().as_bytes()).unwrap();
    assert_eq!(kp, kp2);
    assert_eq!(KeyPair::from(sk), kp);
}

#[test]
fn from_keys_into_keys_and_nonce_next() {
    let alice = KeyPair::random();
    let bob = KeyPair::random();
    let box_ab = CryptoBox::from_keys(bob.public_key(), alice.private_key()).unwrap();
    let box_ba = CryptoBox::from_keys(alice.public_key(), bob.private_key()).unwrap();

    let nonce = Nonce::zero();
    let next_nonce = nonce.next();
    assert_eq!(nonce, Nonce::zero());
    let mut expected = [0u8; Nonce::BYTES];
    expected[0] = 1;
    assert_eq!(next_nonce.as_bytes(), &expected);

    let cipher = box_ab.encrypt(b"hello", &next_nonce).unwrap();
    assert_eq!(box_ba.decrypt(&cipher, &next_nonce).unwrap(), b"hello");

    let expected_pk = alice.public_key().clone();
    let expected_sk = alice.private_key().clone();
    assert_eq!(expected_pk.size(), PublicKey::BYTES);
    assert_eq!(expected_sk.size(), PrivateKey::BYTES);
    assert_eq!(nonce.size(), Nonce::BYTES);

    assert_eq!(alice.clone().into_public_key(), expected_pk);
    assert_eq!(alice.clone().into_private_key(), expected_sk);
    let (sk, pk) = alice.into_keys();
    assert_eq!(sk, expected_sk);
    assert_eq!(pk, expected_pk);
}

#[test]
fn module_level_sealed_box_functions_roundtrip() {
    let bob = KeyPair::random();
    let cipher = cryptobox::encrypt_sealed(b"secret", bob.public_key()).unwrap();
    let plain =
        cryptobox::decrypt_sealed(&cipher, bob.public_key(), bob.private_key()).unwrap();
    assert_eq!(plain, b"secret");

    let mut cipher_buf = [0u8; 6 + CryptoBox::SEAL_BYTES];
    assert_eq!(
        cryptobox::encrypt_sealed_into(b"secret", &mut cipher_buf, bob.public_key()).unwrap(),
        cipher_buf.len()
    );
    let mut plain_buf = [0u8; 6];
    assert_eq!(
        cryptobox::decrypt_sealed_into(&cipher_buf, &mut plain_buf, bob.public_key(), bob.private_key())
            .unwrap(),
        6
    );
    assert_eq!(&plain_buf, b"secret");
}

#[test]
fn short_ciphertext_returns_decryption_failed() {
    let alice = KeyPair::random();
    let bob = KeyPair::random();
    let nonce = Nonce::random();
    let a2b = CryptoBox::from_keys(bob.public_key(), alice.private_key()).unwrap();

    let short = [0u8; CryptoBox::MAC_BYTES - 1];
    let mut out = [0u8; 16];
    assert_eq!(a2b.decrypt(&short, &nonce), Err(Error::DecryptionFailed));
    assert_eq!(
        a2b.decrypt_into(&short, &mut out, &nonce),
        Err(Error::DecryptionFailed)
    );
    assert_eq!(
        cryptobox::decrypt(&short, &nonce, bob.public_key(), alice.private_key()),
        Err(Error::DecryptionFailed)
    );
    assert_eq!(
        cryptobox::decrypt_into(&short, &mut out, &nonce, bob.public_key(), alice.private_key()),
        Err(Error::DecryptionFailed)
    );

    let short_seal = [0u8; CryptoBox::SEAL_BYTES - 1];
    assert_eq!(
        CryptoBox::decrypt_sealed(&short_seal, bob.public_key(), bob.private_key()),
        Err(Error::DecryptionFailed)
    );
    assert_eq!(
        CryptoBox::decrypt_sealed_into(&short_seal, &mut out, bob.public_key(), bob.private_key()),
        Err(Error::DecryptionFailed)
    );
    assert_eq!(
        cryptobox::decrypt_sealed(&short_seal, bob.public_key(), bob.private_key()),
        Err(Error::DecryptionFailed)
    );
    assert_eq!(
        cryptobox::decrypt_sealed_into(&short_seal, &mut out, bob.public_key(), bob.private_key()),
        Err(Error::DecryptionFailed)
    );
}

#[test]
fn public_key_and_nonce_display_and_hash() {
    let kp = KeyPair::random();
    let nonce = Nonce::random();

    assert!(kp.public_key().to_string().starts_with("0x"));
    assert_eq!(
        kp.public_key().to_string(),
        format!("0x{}", hex::encode(kp.public_key().as_bytes()))
    );
    assert!(nonce.to_string().starts_with("0x"));
    assert_eq!(nonce.to_string(), format!("0x{}", hex::encode(nonce.as_bytes())));

    let mut pks = HashSet::new();
    pks.insert(kp.public_key().clone());
    assert!(pks.contains(kp.public_key()));

    let mut nonces = HashSet::new();
    nonces.insert(nonce.clone());
    assert!(nonces.contains(&nonce));
}
