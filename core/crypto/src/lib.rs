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

//! Boson cryptography: Ed25519 signatures, X25519 key agreement, crypto box, secret streams,
//! SHA-256 hashing, key derivation, key backup, random generation, and registration proof of work.

pub mod cryptobox;
mod error;
pub mod hash;
pub mod key_backup;
pub mod key_derivation;
pub mod pow;
pub mod random;
pub mod secret_stream;
pub mod signature;

pub use error::{Error, Result};

/// Initializes libsodium.
///
/// The functions of this crate that call into libsodium invoke this automatically, so applications
/// need not call it explicitly; calling it early only moves the one-time initialization cost.
pub fn init() -> Result<()> {
    static INIT: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if !*INIT.get_or_init(|| libsodium_rs::ensure_init().is_ok()) {
        return Err(Error::InitFailed);
    }
    Ok(())
}

/// Initializes libsodium, or panics when it cannot be initialized.
pub(crate) fn ensure_init() {
    init().expect("libsodium initialization failed");
}

/// Wipes `bytes` in a way the compiler cannot optimize away.
pub(crate) fn memzero(bytes: &mut [u8]) {
    libsodium_rs::utils::memzero(bytes);
}

/// Compares two byte slices in constant time with respect to their contents.
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    libsodium_rs::utils::memcmp(a, b)
}

#[doc(hidden)]
#[must_use]
pub fn random_array<const N: usize>() -> [u8; N] {
    random::secure_array::<N>()
}

#[doc(hidden)]
#[must_use]
pub fn random_bytes(len: usize) -> Vec<u8> {
    random::secure_bytes(len)
}

#[cfg(test)]
mod unitests {
    mod test_cryptobox;
    mod test_hash;
    mod test_key_backup;
    mod test_key_derivation;
    mod test_pow;
    mod test_random;
    mod test_secret_stream;
    mod test_signature;
}
