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

// Ported from Boson.Native.

use crate::{
    key_derivation::{
        context_bytes, derive_key, derive_key_from_context, CONTEXT_BYTES, MASTER_KEY_BYTES,
        MAX_SUBKEY_BYTES, MIN_SUBKEY_BYTES,
    },
    Error,
};

#[test]
fn derives_deterministically_and_enforces_inputs() {
    let key = [7u8; MASTER_KEY_BYTES];
    let context = *b"BosonKdf";
    assert_eq!(derive_key(&key, 1, &context, 32).unwrap(), derive_key(&key, 1, &context, 32).unwrap());
    assert_ne!(derive_key(&key, 1, &context, 32).unwrap(), derive_key(&key, 2, &context, 32).unwrap());
    assert_eq!(
        derive_key(&key[..31], 1, &context, 32),
        Err(Error::InvalidLength {
            what: "master key",
            expected: MASTER_KEY_BYTES,
            actual: 31,
        })
    );
    assert_eq!(
        derive_key(&key, 1, &context[..7], 32),
        Err(Error::InvalidLength {
            what: "KDF context",
            expected: CONTEXT_BYTES,
            actual: 7,
        })
    );
    assert_eq!(
        derive_key(&key, 1, &context, MIN_SUBKEY_BYTES - 1),
        Err(Error::InvalidLengthRange {
            what: "subkey",
            min: MIN_SUBKEY_BYTES,
            max: MAX_SUBKEY_BYTES,
            actual: MIN_SUBKEY_BYTES - 1,
        })
    );
    assert_eq!(
        derive_key(&key, 1, &context, MAX_SUBKEY_BYTES + 1),
        Err(Error::InvalidLengthRange {
            what: "subkey",
            min: MIN_SUBKEY_BYTES,
            max: MAX_SUBKEY_BYTES,
            actual: MAX_SUBKEY_BYTES + 1,
        })
    );
    assert!(matches!(context_bytes(""), Err(Error::InvalidInput(_))));

    // Master key validation runs before context validation in derive_key_from_context.
    let err = derive_key_from_context(&key[..31], 1, "", 32).unwrap_err();
    assert_eq!(
        err,
        Error::InvalidLength {
            what: "master key",
            expected: MASTER_KEY_BYTES,
            actual: 31,
        }
    );
    assert!(err.to_string().contains("master key"));
}

#[test]
fn matches_java_and_libsodium_known_answer_vectors() {
    let master_key: [u8; MASTER_KEY_BYTES] = std::array::from_fn(|i| i as u8);
    let context = *b"KDF test";

    assert_eq!(
        hex::encode(derive_key(&master_key, 0, &context, 32).unwrap()),
        "c13fcc2e6cd0cd0f82d93b163a5696c5105378f8c629d36baf3ae0239de9c280"
    );
    assert_eq!(
        hex::encode(derive_key(&master_key, 1, &context, 16).unwrap()),
        "3c387fab802aae447033073e76ee002c"
    );
    assert_eq!(
        hex::encode(derive_key(&master_key, 2, &context, 64).unwrap()),
        "1944da61ff18dc2028c3578ac85be904931b83860896598f62468f1cb5471c6a344c945dbc62c9aaf70feb62472d17775ea5db6ed5494c68b7a9a59761f39614"
    );
    assert_eq!(
        hex::encode(derive_key(&master_key, u64::MAX, &context, 32).unwrap()),
        "500c3043b2b9177ec843ecbe9f98f92d8c11fbbd10a225ab844548de89c21d55"
    );
    assert_eq!(
        hex::encode(derive_key(&master_key, i64::MAX as u64, &context, 32).unwrap()),
        "53ea7c0e4328f827a6079c3db8ba9eae1b1f94d91f6eccf25c39b41fd2fcbb02"
    );

    assert_eq!(hex::encode(context_bytes("Examples").unwrap()), "eb016430bdcb8dc6");
    assert_eq!(
        hex::encode(derive_key_from_context(&master_key, 1, "Examples", 32).unwrap()),
        "a6a00d076ad2ac30d383f45064a0072826775e70f1ea90d9a8cc68d2cfb616e3"
    );
    assert_eq!(hex::encode(context_bytes("boson.kdf").unwrap()), "360aedb931bd498f");
    assert_eq!(
        hex::encode(derive_key_from_context(&master_key, 7, "boson.kdf", 32).unwrap()),
        "95197bd7e2af95d0bae701cc7469181dce25099cb4275737132fdcf7d8605bbe"
    );
}
