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

// Ported from Boson.Native, adapted to this crate's API.

use std::{collections::HashSet, str::FromStr};

use crate::{
    signature::{self, KeyPair, PrivateKey, PublicKey, Signature},
    Error,
};

#[test]
fn sign_and_verify_roundtrip() {
    let kp = KeyPair::random();
    let msg = b"boson signature test";
    let sig = kp.private_key().sign(msg).unwrap();
    assert!(kp.public_key().verify(msg, &sig));
    assert!(!kp.public_key().verify(b"tampered", &sig));
    assert!(signature::verify(
        msg,
        &signature::sign(msg, kp.private_key()).unwrap(),
        kp.public_key()
    ));
}

#[test]
fn private_key_is_seed_then_public_key() {
    let kp = KeyPair::random();
    let sk = kp.private_key().as_bytes();
    assert_eq!(sk.len(), PrivateKey::BYTES);
    // libsodium private keys carry the public key in the trailing 32 bytes.
    assert_eq!(&sk[32..], kp.public_key().as_bytes());
    assert_eq!(&sk[..32], kp.private_key().seed());
    assert_eq!(PublicKey::from_private_key(kp.private_key()), *kp.public_key());
}

#[test]
fn from_seed_is_deterministic() {
    let seed = [7u8; KeyPair::SEED_BYTES];
    let a = KeyPair::try_from_seed(&seed).unwrap();
    let b = KeyPair::try_from_seed(&seed).unwrap();
    assert_eq!(a, b);
    assert_eq!(a.public_key(), b.public_key());
    assert_eq!(a.private_key(), b.private_key());
}

#[test]
fn keypair_from_private_key_recovers_public() {
    let kp = KeyPair::random();
    let kp2 = KeyPair::try_from(kp.private_key().as_bytes()).unwrap();
    assert_eq!(kp.public_key(), kp2.public_key());
    assert_eq!(KeyPair::from(kp.private_key()).public_key(), kp.public_key());
}

#[test]
fn wrong_length_signature_returns_false() {
    let kp = KeyPair::random();
    assert!(!kp.public_key().verify(b"x", &[0u8; 10]));
    assert!(!Signature::verify(b"x", &[0u8; 10], kp.public_key()));
}

#[test]
fn derive_is_deterministic_and_context_sensitive() {
    let kp = KeyPair::random();
    let a = kp.private_key().derive_with_context(1, "boson").unwrap();
    let b = kp.private_key().derive_with_context(1, "boson").unwrap();
    let c = kp.private_key().derive_with_context(2, "boson").unwrap();
    assert_eq!(a, b);
    assert_ne!(a, c);

    let kp_derived = kp.derive_with_context(1, "boson").unwrap();
    assert_eq!(kp_derived.private_key(), &a);
    assert_eq!(kp_derived.public_key(), &PublicKey::from_private_key(&a));
}

#[test]
fn signature_matches_the_key_operations() {
    let kp = KeyPair::random();
    let sig = kp.private_key().sign(b"message").unwrap();
    assert_eq!(sig.len(), Signature::BYTES);
    assert_eq!(Signature::sign(b"message", kp.private_key()).unwrap(), sig);
    assert_eq!(signature::sign(b"message", kp.private_key()).unwrap(), sig);

    assert!(Signature::verify(b"message", &sig, kp.public_key()));
    assert!(!Signature::verify(b"tampered", &sig, kp.public_key()));
    assert!(!Signature::verify(b"message", &sig[..10], kp.public_key()));
}

#[test]
fn display_and_from_str_roundtrip() {
    let kp = KeyPair::random();
    let pk_str = kp.public_key().to_string();
    assert!(pk_str.starts_with("0x"));
    assert_eq!(PublicKey::from_str(&pk_str).unwrap(), *kp.public_key());
    assert_eq!(
        PublicKey::try_from(kp.public_key().to_base58().as_str()).unwrap(),
        *kp.public_key()
    );

    let sk_hex = kp.private_key().to_hexstr();
    assert_eq!(PrivateKey::try_from_hexstr(&sk_hex).unwrap(), *kp.private_key());
    assert_eq!(
        PrivateKey::try_from_hexstr(&sk_hex[2..]).unwrap(),
        *kp.private_key()
    );
    assert_eq!(
        PrivateKey::try_from_base58(&kp.private_key().to_base58()).unwrap(),
        *kp.private_key()
    );
}

#[test]
fn private_keys_are_redacted() {
    let kp = KeyPair::random();
    assert_eq!(format!("{}", kp.private_key()), "<redacted>");
    assert_eq!(
        format!("{:?}", kp.private_key()),
        "Signature::PrivateKey(<redacted>)"
    );
    assert!(format!("{:?}", kp).contains("Signature::PrivateKey(<redacted>)"));
    assert!(kp.private_key().to_hexstr().starts_with("0x"));
}

#[test]
fn hex_parsing_accepts_uppercase_prefix() {
    let kp = KeyPair::random();
    let pk_upper = format!("0X{}", &kp.public_key().to_hexstr()[2..]);
    assert_eq!(PublicKey::from_str(&pk_upper).unwrap(), *kp.public_key());
    assert_eq!(PublicKey::try_from(pk_upper.as_str()).unwrap(), *kp.public_key());

    let sk_upper = format!("0X{}", &kp.private_key().to_hexstr()[2..]);
    assert_eq!(PrivateKey::try_from_hexstr(&sk_upper).unwrap(), *kp.private_key());
}

#[test]
fn mismatched_private_key_halves_are_rejected() {
    let kp = KeyPair::random();
    let other = KeyPair::random();
    let mut bad = kp.private_key().as_bytes().to_vec();
    bad[32..].copy_from_slice(other.public_key().as_bytes());

    let err = PrivateKey::try_from(bad.as_slice()).unwrap_err();
    assert_eq!(err, Error::KeyMismatch);
    assert_eq!(
        PrivateKey::try_from_hexstr(&format!("0x{}", hex::encode(&bad))).unwrap_err(),
        Error::KeyMismatch
    );
    assert_eq!(
        PrivateKey::try_from_base58(&bs58::encode(&bad).into_string()).unwrap_err(),
        Error::KeyMismatch
    );
    assert_eq!(KeyPair::try_from(bad.as_slice()).unwrap_err(), Error::KeyMismatch);
}

#[test]
fn keypair_consuming_accessors_and_public_key_hashing() {
    let kp = KeyPair::random();
    let expected_pk = kp.public_key().clone();
    let expected_sk = kp.private_key().clone();
    assert_eq!(expected_pk.size(), PublicKey::BYTES);
    assert_eq!(expected_sk.size(), PrivateKey::BYTES);

    assert_eq!(kp.clone().into_public_key(), expected_pk);
    assert_eq!(kp.clone().into_private_key(), expected_sk);
    let (sk, pk) = kp.into_keys();
    assert_eq!(sk, expected_sk);
    assert_eq!(pk, expected_pk);

    let mut set = HashSet::new();
    set.insert(pk.clone());
    assert!(set.contains(&expected_pk));
}
