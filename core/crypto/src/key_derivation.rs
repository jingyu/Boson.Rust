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

//! Libsodium-compatible key derivation (`crypto_kdf`), matching the Java SDK's `KeyDerivation`.
//!
//! [`derive_key`] takes an 8-byte context and is wire-compatible with libsodium.
//! [`derive_key_from_context`] is a Boson extension that accepts a context string of any length
//! and folds its SHA-256 digest down to [`CONTEXT_BYTES`] bytes via [`context_bytes`].

use libsodium_rs::crypto_kdf;
use static_assertions::const_assert;

use crate::{Error, Result};

/// Length in bytes of the master key.
pub const MASTER_KEY_BYTES: usize = 32;
/// Length in bytes of the derivation context.
pub const CONTEXT_BYTES: usize = 8;
/// Minimum length in bytes of a derived subkey.
pub const MIN_SUBKEY_BYTES: usize = 16;
/// Maximum length in bytes of a derived subkey.
pub const MAX_SUBKEY_BYTES: usize = 64;

const_assert!(MASTER_KEY_BYTES == crypto_kdf::KEYBYTES);
const_assert!(CONTEXT_BYTES == crypto_kdf::CONTEXTBYTES);
const_assert!(MIN_SUBKEY_BYTES == crypto_kdf::BYTES_MIN);
const_assert!(MAX_SUBKEY_BYTES == crypto_kdf::BYTES_MAX);

/// Derives a subkey with libsodium's `crypto_kdf` construction.
///
/// # Errors
///
/// Returns [`Error::InvalidLength`] or [`Error::InvalidLengthRange`] if `master_key`, `context`,
/// or `sub_key_length` is out of range, or [`Error::KeyDerivationFailed`] if libsodium key
/// derivation fails.
pub fn derive_key(
    master_key: &[u8],
    sub_key_id: u64,
    context: &[u8],
    sub_key_length: usize,
) -> Result<Vec<u8>> {
    check_master_key(master_key)?;
    if context.len() != CONTEXT_BYTES {
        return Err(Error::InvalidLength {
            what: "KDF context",
            expected: CONTEXT_BYTES,
            actual: context.len(),
        });
    }
    check_subkey_length(sub_key_length)?;

    crate::ensure_init();
    let key = crypto_kdf::Key::from_slice(master_key).map_err(|_| Error::KeyDerivationFailed)?;
    crypto_kdf::derive_from_key(sub_key_length, sub_key_id, context, &key)
        .map_err(|_| Error::KeyDerivationFailed)
}

/// Reduces a context string to the fixed 8-byte KDF context, as Java does.
///
/// # Errors
///
/// Returns [`Error::InvalidInput`] if `context` is empty.
pub fn context_bytes(context: &str) -> Result<[u8; CONTEXT_BYTES]> {
    if context.is_empty() {
        return Err(Error::InvalidInput("KDF context must not be empty"));
    }
    let digest = crate::hash::sha256(context.as_bytes());
    let mut output = [0u8; CONTEXT_BYTES];
    for (index, byte) in digest.iter().enumerate() {
        output[index % CONTEXT_BYTES] = output[index % CONTEXT_BYTES].wrapping_add(*byte);
    }
    Ok(output)
}

/// Derives a subkey from a string context.
///
/// # Errors
///
/// Returns [`Error::InvalidLength`] if `master_key` has invalid length, [`Error::InvalidInput`]
/// if `context` is empty, [`Error::InvalidLengthRange`] if `sub_key_length` is out of range, or
/// [`Error::KeyDerivationFailed`] if derivation fails.
pub fn derive_key_from_context(
    master_key: &[u8],
    sub_key_id: u64,
    context: &str,
    sub_key_length: usize,
) -> Result<Vec<u8>> {
    check_master_key(master_key)?;
    derive_key(
        master_key,
        sub_key_id,
        &context_bytes(context)?,
        sub_key_length,
    )
}

fn check_master_key(master_key: &[u8]) -> Result<()> {
    if master_key.len() != MASTER_KEY_BYTES {
        return Err(Error::InvalidLength {
            what: "master key",
            expected: MASTER_KEY_BYTES,
            actual: master_key.len(),
        });
    }
    Ok(())
}

fn check_subkey_length(sub_key_length: usize) -> Result<()> {
    if !(MIN_SUBKEY_BYTES..=MAX_SUBKEY_BYTES).contains(&sub_key_length) {
        return Err(Error::InvalidLengthRange {
            what: "subkey",
            min: MIN_SUBKEY_BYTES,
            max: MAX_SUBKEY_BYTES,
            actual: sub_key_length,
        });
    }
    Ok(())
}
