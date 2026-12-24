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

use boson::{
    crypto::Error,
    signature::{self, KeyPair, PrivateKey, PublicKey, Signature},
    Id,
};

use crate::create_random_bytes;

/*
# PrivateKey APIs.
   - try_from(&str)
   - try_from(&[u8])
   - size()
   - as_bytes()
   - sign(data) -> Result<[u8; Signature::BYTES]>
*/

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sk_from_str1() {
        let sk: Result<PrivateKey, Error> = "0xa3218958b88d86dead1a58b439a22c161e0573022738b570210b123dc0b046fa87882aa50be1c29254aef7a59cd367132016c2489200300044485102f82622d3".try_into();
        assert_eq!(sk.is_ok(), true);
        let sk = sk.unwrap();
        assert_eq!(sk.size(), PrivateKey::BYTES);
        assert_eq!(sk.as_bytes().len(), PrivateKey::BYTES);
    }

    #[test]
    fn test_sk_from_hexstr() {
        let kp = signature::KeyPair::random();
        let sk_str = kp.private_key().to_hexstr();

        let result: Result<PrivateKey, Error> = sk_str.as_str().try_into();
        assert!(result.is_ok());
        let sk = result.unwrap();
        assert_eq!(sk.size(), PrivateKey::BYTES);
        assert_eq!(sk.as_bytes().len(), PrivateKey::BYTES);
        assert_eq!(sk_str, sk.to_hexstr());
    }

    #[test]
    fn test_sk_from_base58str() {
        let kp = signature::KeyPair::random();
        let sk_str = kp.private_key().to_base58();

        let result: Result<PrivateKey, Error> = sk_str.as_str().try_into();
        assert!(result.is_ok());
        let sk = result.unwrap();
        assert_eq!(sk.size(), PrivateKey::BYTES);
        assert_eq!(sk.as_bytes().len(), PrivateKey::BYTES);
        assert_eq!(sk_str, sk.to_base58());
    }

    #[test]
    fn test_sk_tryfrom_bytes() {
        let bytes = KeyPair::random().private_key().as_bytes().to_vec();
        let sk = PrivateKey::try_from(bytes.as_slice());
        assert_eq!(sk.is_ok(), true);
        assert_eq!(sk.as_ref().unwrap().size(), PrivateKey::BYTES);
        assert_eq!(sk.as_ref().unwrap().as_bytes(), bytes);
    }

    #[test]
    fn test_sk_sign() {
        let plain = create_random_bytes(256);
        let bytes = KeyPair::random().private_key().as_bytes().to_vec();
        let sk = PrivateKey::try_from(bytes.as_slice());
        assert_eq!(sk.is_ok(), true);

        let sk = sk.unwrap();
        let rc = sk.sign(&plain);
        assert_eq!(rc.is_ok(), true);
        assert_eq!(rc.unwrap().len(), Signature::BYTES);
    }

    /*
    # PublicKey APIs.
        - try_from(&[u8])
        - size()
        - as_bytes()
        - verify(data, signature) -> bool
    */
    #[test]
    fn test_pk_tryfrom_bytes() {
        let bytes = create_random_bytes(PublicKey::BYTES);
        let pk = PublicKey::try_from(bytes.as_slice());
        assert_eq!(pk.is_ok(), true);
        assert_eq!(pk.as_ref().unwrap().size(), PublicKey::BYTES);
        assert_eq!(pk.as_ref().unwrap().as_bytes(), bytes);
    }

    #[test]
    fn test_pk_verify1() {
        let kp = KeyPair::random();

        let plain = create_random_bytes(256);
        let rc = kp.private_key().sign(&plain);
        assert_eq!(rc.is_ok(), true);

        let sig = rc.unwrap();
        assert_eq!(sig.len(), Signature::BYTES);

        assert!(kp.public_key().verify(&plain, &sig));
    }

    #[test]
    fn test_pk_verify2() {
        let kp = KeyPair::new();

        let plain = create_random_bytes(256);
        let rc = kp.private_key().sign(&plain);
        assert_eq!(rc.is_ok(), true);

        let sig = rc.unwrap();
        assert_eq!(sig.len(), Signature::BYTES);

        assert!(kp.public_key().verify(&plain, &sig));
    }

    #[test]
    fn test_pk_into_id() {
        let kp = KeyPair::new();
        let id: Id = kp.public_key().into();
        let pk = id.to_signature_key();
        assert_eq!(kp.into_public_key(), pk);
    }

    /*
    # KeyPair APIs.
    - try_from(&[u8])
    - from(&PrivateKey)
    - from(&siganture::KeyPair)
    - new()
    - random()
    - try_from_seed(&[u8])
    - private_key()
    - into_private_key()
    - public_key()
    - into_public_key()
    - into_keys()
    */

    #[test]
    fn test_keypair_tryfrom_bytes() {
        let bytes = KeyPair::random().private_key().as_bytes().to_vec();
        let sk = PrivateKey::try_from(bytes.as_slice());
        assert_eq!(sk.is_ok(), true);

        let kp = KeyPair::try_from(sk.unwrap().as_bytes());
        assert_eq!(kp.is_ok(), true);
        let kp = kp.unwrap();
        assert_eq!(kp.private_key().clone(), kp.clone().into_private_key());
        assert_eq!(kp.public_key().clone(), kp.into_public_key());
    }

    #[test]
    fn test_keypair_tryfrom_sk1() {
        let bytes = KeyPair::random().private_key().as_bytes().to_vec();
        let sk = PrivateKey::try_from(bytes.as_slice());
        let kp = KeyPair::from(sk.unwrap());
        assert_eq!(kp.private_key().clone(), kp.clone().into_private_key());
        assert_eq!(kp.public_key().clone(), kp.into_public_key());
    }

    #[test]
    fn test_keypair_tryfrom_sk2() {
        let kp = signature::KeyPair::random();
        let kp_str = kp.private_key().to_hexstr();

        let sk = PrivateKey::try_from(kp_str.as_str());
        assert_eq!(sk.is_ok(), true);
        let sk = sk.unwrap();
        assert_eq!(sk.size(), PrivateKey::BYTES);
        assert_eq!(sk.as_bytes().len(), PrivateKey::BYTES);
        assert_eq!(sk.as_bytes(), kp.private_key().as_bytes());
        assert_eq!(sk.as_bytes(), kp.into_private_key().as_bytes());
    }

    #[test]
    fn test_keypair_new() {
        let kp = KeyPair::new();
        assert_eq!(kp.private_key().clone(), kp.clone().into_private_key());
        assert_eq!(kp.public_key().clone(), kp.into_public_key());
    }

    #[test]
    fn test_keypair_random() {
        let kp = KeyPair::random();
        assert_eq!(kp.private_key().clone(), kp.clone().into_private_key());
        assert_eq!(kp.public_key().clone(), kp.into_public_key());
    }

    #[test]
    fn test_keypair_tryfrom_seeds() {
        let bytes = create_random_bytes(KeyPair::SEED_BYTES);
        let kp = KeyPair::try_from_seed(bytes.as_slice());
        assert_eq!(kp.is_ok(), true);
        let kp = kp.unwrap();
        assert_eq!(kp.private_key().clone(), kp.clone().into_private_key());
        assert_eq!(kp.public_key().clone(), kp.into_public_key());
    }

    /*
    * Signature APIs (as the Java SDK's Signature)
    - BYTES
    - sign(message, sk) -> Result<[u8; Signature::BYTES]>
    - verify(message, sig, pk) -> bool
    */
    #[test]
    fn test_signature() {
        let kp = KeyPair::random();
        let data = create_random_bytes(224);

        let rc = Signature::sign(&data, kp.private_key());
        assert_eq!(rc.is_ok(), true);
        let sig_data = rc.unwrap();
        assert_eq!(sig_data.len(), Signature::BYTES);

        assert!(Signature::verify(&data, &sig_data, kp.public_key()));
        assert!(!Signature::verify(&data[1..], &sig_data, kp.public_key()));
    }

    /**
     Global APIs.
    - sign(data, sk) -> Result<[u8; Signature::BYTES]>
    - verify(data, sig, pk) -> bool
    */
    #[test]
    fn test_signature_sign() {
        let kp = KeyPair::random();
        let data = create_random_bytes(256);
        let rc = signature::sign(&data, kp.private_key());
        assert_eq!(rc.is_ok(), true);
        let sig = rc.unwrap();
        assert_eq!(sig.len(), Signature::BYTES);

        assert!(signature::verify(&data, &sig, kp.public_key()));
    }
}
