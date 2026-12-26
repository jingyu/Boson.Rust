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

use super::{ApiResult, CryptoContext, Id};

/// An entity capable of signing, verifying, encrypting, and decrypting.
pub trait Identity {
    /// Returns the identifier of this identity.
    fn id(&self) -> &Id;

    /// Signs `data` and returns the 64-byte Ed25519 signature in a new vector.
    fn sign(&self, data: &[u8]) -> ApiResult<Vec<u8>>;

    /// Signs `data` with this identity's private signing key.
    ///
    /// Writes the 64-byte Ed25519 signature to `sig` and returns the number of
    /// bytes written.
    fn sign_into(&self, data: &[u8], sig: &mut [u8]) -> ApiResult<usize>;

    /// Verifies that `sig` is a valid signature over `data` for this identity.
    ///
    /// Returns `Ok(true)` for a valid signature and `Ok(false)` for an invalid
    /// signature.
    fn verify(&self, data: &[u8], sig: &[u8]) -> ApiResult<bool>;

    /// Encrypts `plain` for `rec` and returns nonce-prefixed ciphertext in a new vector.
    fn encrypt(&self, rec: &Id, plain: &[u8]) -> ApiResult<Vec<u8>>;

    /// Decrypts nonce-prefixed `cipher` from `sender` and returns the plaintext in a new vector.
    fn decrypt(&self, sender: &Id, cipher: &[u8]) -> ApiResult<Vec<u8>>;

    /// Encrypts `plain` for `recipient` using this identity's private encryption key.
    ///
    /// Prepends a random nonce to `cipher` and returns the number of bytes written.
    fn encrypt_into(&self, recipient: &Id, plain: &[u8], cipher: &mut [u8]) -> ApiResult<usize>;

    /// Decrypts `cipher` received from `sender` into `plain`.
    ///
    /// The ciphertext must begin with the nonce written by [`Identity::encrypt`] or
    /// [`Identity::encrypt_into`]. Returns the number of plaintext bytes written.
    fn decrypt_into(&self, sender: &Id, cipher: &[u8], plain: &mut [u8]) -> ApiResult<usize>;

    /// Encrypts with a supplied nonce and returns raw ciphertext in a new vector.
    fn encrypt_with_nonce(
        &self,
        rec: &Id,
        nonce: &[u8],
        plain: &[u8],
    ) -> ApiResult<Vec<u8>>;

    /// Decrypts raw ciphertext with a supplied nonce and returns the plaintext.
    fn decrypt_with_nonce(
        &self,
        sender: &Id,
        nonce: &[u8],
        cipher: &[u8],
    ) -> ApiResult<Vec<u8>>;

    /// Encrypts `plain` with a supplied nonce into `cipher`, returning bytes written.
    fn encrypt_with_nonce_into(
        &self,
        recipient: &Id,
        nonce: &[u8],
        plain: &[u8],
        cipher: &mut [u8],
    ) -> ApiResult<usize>;

    /// Decrypts raw ciphertext produced by [`Identity::encrypt_with_nonce`] into `plain`.
    ///
    /// `cipher` must not contain a nonce prefix; pass the nonce explicitly.
    fn decrypt_with_nonce_into(
        &self,
        sender: &Id,
        nonce: &[u8],
        cipher: &[u8],
        plain: &mut [u8],
    ) -> ApiResult<usize>;

    /// Creates a reusable encryption context for communication with the identity `id`.
    ///
    /// The resulting context combines this identity's private encryption key with
    /// the peer's public encryption key.
    fn create_crypto_context(&self, _id: &Id) -> ApiResult<CryptoContext>;
}
