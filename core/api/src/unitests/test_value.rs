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

use crate::{
    cryptobox,
    cryptobox::CryptoBox,
    signature,
    CryptoIdentity,
    EncryptedBuilder,
    Id,
    Identity,
    ImmutableBuilder as ValueBuilder,
    SignedBuilder,
    Value,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_immutable() {
        let data = crate::random_bytes(32);
        let rc = ValueBuilder::new(&data).build();
        assert_eq!(rc.is_ok(), true);

        let val: Value = rc.unwrap();
        assert_eq!(val.is_mutable(), false);
        assert_eq!(val.is_signed(), false);
        assert_eq!(val.is_encrypted(), false);
        assert_eq!(val.is_valid(), true);
        assert_eq!(val.public_key().is_some(), false);
        assert_eq!(val.private_key().is_some(), false);
        assert_eq!(val.recipient().is_some(), false);
        assert_eq!(val.signature().is_some(), false);
        assert_eq!(val.nonce().is_some(), false);
        assert_eq!(val.sequence_number(), 0);
        assert_eq!(val.data(), &data);

        let ser = serde_cbor::to_vec(&val).expect("Failed to serialize value");
        let des: Value = serde_cbor::from_slice(&ser).expect("Failed to deserialize value");
        assert_eq!(val, des);

        assert_eq!(des.is_mutable(), false);
        assert_eq!(des.is_signed(), false);
        assert_eq!(des.is_encrypted(), false);
        assert_eq!(des.is_valid(), true);
        assert_eq!(des.public_key().is_some(), false);
        assert_eq!(des.private_key().is_some(), false);
        assert_eq!(des.recipient().is_some(), false);
        assert_eq!(des.signature().is_some(), false);
        assert_eq!(des.nonce().is_some(), false);
        assert_eq!(des.sequence_number(), 0);
        assert_eq!(des.data(), &data);
    }

    #[test]
    fn test_signed() {
        let data = crate::random_bytes(32);
        let kp = signature::KeyPair::random();
        let seq = 55;
        let rc = SignedBuilder::new(&data)
            .with_keypair(&kp)
            .with_sequence_number(seq)
            .build();
        assert_eq!(rc.is_ok(), true);

        let val: Value = rc.unwrap();
        assert_eq!(val.is_mutable(), true);
        assert_eq!(val.is_signed(), true);
        assert_eq!(val.is_encrypted(), false);
        assert_eq!(val.is_valid(), true);
        assert_eq!(val.public_key().is_some(), true);
        assert_eq!(val.private_key().is_some(), true);
        assert_eq!(val.recipient().is_some(), false);
        assert_eq!(val.signature().is_some(), true);
        assert_eq!(val.nonce().is_none(), true);
        assert_eq!(val.sequence_number(), seq);
        assert_eq!(val.data(), &data);

        assert_eq!(val.public_key(), Some(kp.public_key().into()).as_ref());
        assert_eq!(val.private_key(), Some(kp.private_key()));
        assert_eq!(val.nonce(), None);

        let ser = serde_cbor::to_vec(&val).expect("Failed to serialize value");
        let des: Value = serde_cbor::from_slice(&ser).expect("Failed to deserialize value");

        assert_eq!(des.is_mutable(), true);
        assert_eq!(des.is_signed(), true);
        assert_eq!(des.is_encrypted(), false);
        assert_eq!(des.is_valid(), true);
        assert_eq!(des.public_key(), Some(kp.public_key().into()).as_ref());
        assert_eq!(des.private_key(), None);
        assert_eq!(des.recipient().is_none(), true);
        assert_eq!(des.signature(), val.signature());
        assert_eq!(des.nonce(), None);
        assert_eq!(des.sequence_number(), seq);
        assert_eq!(des.data(), &data);
    }

    #[test]
    fn signed_value_matches_java() {
        // Java Value.signedBuilder(), Ed25519 test seed [99; 32], sequence 257.
        let java_value: Value = serde_json::from_str(concat!(
            r#"{"k":"CJfRUQxyonG6B5mnztsNUqxknbFT89DJdrdrzV9F96mU","seq":"257","#,
            r#""sig":"zkbtSraWJXDZ9iWRVMIYFboPPnlBbF-H8lZOrw3awsT0Ao5uKQWy2vJZRar0elKOWwkag8-u-6dIh3ssv74xCg","#,
            r#""v":"SmF2YSB2YWx1ZSBzaWduYXR1cmUgdmVjdG9y"}"#,
        )).unwrap();
        let key = signature::KeyPair::try_from_seed(&[99; 32]).unwrap();
        let rust_value = SignedBuilder::new(b"Java value signature vector")
            .with_keypair(&key)
            .with_sequence_number(257)
            .build()
            .unwrap();
        assert!(java_value.is_valid());
        assert_eq!(rust_value.id(), Id::from(key.public_key()));
        assert_eq!(rust_value, java_value);
    }

    #[test]
    fn test_encrypted() {
        let data = crate::random_bytes(32);
        let kp = signature::KeyPair::random();
        let nonce = cryptobox::Nonce::random();
        let recipient_identity = CryptoIdentity::random();
        let rec: Id = recipient_identity.id().clone();
        let rc = EncryptedBuilder::new(&data, &rec)
            .with_keypair(&kp)
            .with_nonce(&nonce)
            .with_sequence_number(55)
            .build();
        assert_eq!(rc.is_ok(), true);

        let val: Value = rc.unwrap();
        assert_eq!(val.is_mutable(), true);
        assert_eq!(val.is_signed(), true);
        assert_eq!(val.is_encrypted(), true);
        assert_eq!(val.is_valid(), true);
        assert_eq!(val.public_key().is_some(), true);
        assert_eq!(val.private_key().is_some(), true);
        assert_eq!(val.recipient().is_some(), true);
        assert_eq!(val.nonce().is_some(), true);
        assert_eq!(val.signature().is_some(), true);
        assert_eq!(val.sequence_number(), 55);
        assert_ne!(val.data(), &data);
        assert_eq!(val.data().len(), data.len() + CryptoBox::MAC_BYTES);
        assert_eq!(val.recipient(), Some(rec).as_ref());
        assert_eq!(val.nonce(), Some(&nonce));
        assert_eq!(val.public_key(), Some(&kp.public_key().into()));
        assert_eq!(val.private_key(), Some(kp.private_key()));

        let ser = serde_cbor::to_vec(&val).expect("Failed to serialize value");
        let des: Value = serde_cbor::from_slice(&ser).expect("Failed to deserialize value");

        assert_eq!(des.is_mutable(), true);
        assert_eq!(des.is_signed(), true);
        assert_eq!(des.is_encrypted(), true);
        assert_eq!(des.is_valid(), true);
        assert_eq!(des.public_key(), Some(&kp.public_key().into()));
        assert_eq!(des.private_key(), None);
        assert_eq!(des.recipient(), Some(rec).as_ref());
        assert_eq!(des.nonce(), Some(&nonce));
        assert_eq!(des.signature(), val.signature());
        assert_eq!(des.sequence_number(), 55);
        assert_eq!(des.data(), val.data());

        let plain = des
            .decrypt_data(&recipient_identity)
            .expect("recipient should decrypt the value");
        assert_eq!(plain, data);
    }
}
