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

//! Public-key (Curve25519) authenticated encryption, mirroring the Java SDK's `CryptoBox`.
//!
//! A [`CryptoBox`] instance holds a precomputed shared key (`crypto_box_beforenm`) for a
//! sender/receiver pair; its [`encrypt`](CryptoBox::encrypt) and [`decrypt`](CryptoBox::decrypt)
//! methods perform per-message `afternm` operations. One-shot [`encrypt`] / [`decrypt`] and
//! anonymous sealed-box [`encrypt_sealed`] / [`decrypt_sealed`] helpers are also provided.

use std::{
    fmt,
    hash::{Hash, Hasher},
};

use libsodium_rs::{
    crypto_box as cbox,
    crypto_hash::sha512,
    crypto_scalarmult::curve25519,
    utils,
};
use static_assertions::const_assert;

use crate::{signature, Error, Result};

const_assert!(PrivateKey::BYTES == cbox::SECRETKEYBYTES);
const_assert!(PublicKey::BYTES == cbox::PUBLICKEYBYTES);
const_assert!(Nonce::BYTES == cbox::NONCEBYTES);
const_assert!(KeyPair::SEED_BYTES == 32);
const_assert!(CryptoBox::SYMMETRIC_KEY_BYTES == cbox::BEFORENMBYTES);
const_assert!(CryptoBox::MAC_BYTES == cbox::MACBYTES);
const_assert!(CryptoBox::SEAL_BYTES == cbox::SEALBYTES);

/// A Curve25519 (`crypto_box`) private key (32 bytes).
///
/// The inner [`libsodium_rs::crypto_box::SecretKey`] zeroes key material automatically on `Drop`.
#[derive(Clone)]
pub struct PrivateKey(cbox::SecretKey);

impl PartialEq for PrivateKey {
    fn eq(&self, other: &Self) -> bool {
        crate::constant_time_eq(self.0.as_bytes(), other.0.as_bytes())
    }
}

impl Eq for PrivateKey {}

impl PrivateKey {
    /// Length in bytes of a Curve25519 private key.
    pub const BYTES: usize = 32;

    fn from_secret_bytes(bytes: &mut [u8; Self::BYTES]) -> Self {
        let key = cbox::SecretKey::from_bytes(bytes)
            .expect("32-byte array matches crypto_box::SECRETKEYBYTES");
        crate::memzero(bytes);
        Self(key)
    }

    /// Derives a Curve25519 private key from a 32-byte seed (`crypto_box_seed_keypair`).
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLength`] if `seed` is not [`KeyPair::SEED_BYTES`] bytes long.
    pub fn from_seed(seed: &[u8]) -> Result<Self> {
        if seed.len() != KeyPair::SEED_BYTES {
            return Err(Error::InvalidLength {
                what: "seed",
                expected: KeyPair::SEED_BYTES,
                actual: seed.len(),
            });
        }

        // Matches libsodium crypto_box_seed_keypair and Java BouncyCastleCryptoProvider:
        // secret key = SHA-512(seed)[0..32], avoiding an unused scalarmult_base.
        crate::ensure_init();
        let mut digest = sha512::hash(seed);
        let key = cbox::SecretKey::from_bytes(&digest[..Self::BYTES])
            .expect("SHA-512 digest prefix matches crypto_box::SECRETKEYBYTES");
        crate::memzero(&mut digest);
        Ok(Self(key))
    }

    /// Returns the length in bytes of this private key ([`Self::BYTES`]).
    #[must_use]
    pub const fn size(&self) -> usize {
        Self::BYTES
    }

    /// Returns the raw bytes of this private key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes().as_slice()
    }
}

impl TryFrom<&[u8]> for PrivateKey {
    type Error = Error;
    fn try_from(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != Self::BYTES {
            return Err(Error::InvalidLength {
                what: "private key",
                expected: Self::BYTES,
                actual: bytes.len(),
            });
        }
        let key = cbox::SecretKey::from_bytes(bytes)
            .expect("validated slice matches crypto_box::SECRETKEYBYTES");
        Ok(Self(key))
    }
}

impl TryFrom<&signature::PrivateKey> for PrivateKey {
    type Error = Error;
    fn try_from(sk: &signature::PrivateKey) -> Result<Self> {
        let mut bytes = sk.to_curve25519()?;
        Ok(Self::from_secret_bytes(&mut bytes))
    }
}

impl AsRef<[u8]> for PrivateKey {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

// Private keys never print: as_bytes() gives one on purpose.
impl fmt::Display for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CryptoBox::PrivateKey(<redacted>)")
    }
}

/// A Curve25519 (`crypto_box`) public key (32 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey(cbox::PublicKey);

impl Hash for PublicKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.as_bytes().hash(state);
    }
}

impl PublicKey {
    /// Length in bytes of a Curve25519 public key.
    pub const BYTES: usize = 32;

    /// Returns the length in bytes of this public key ([`Self::BYTES`]).
    #[must_use]
    pub const fn size(&self) -> usize {
        Self::BYTES
    }

    /// Returns the raw bytes of this public key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes().as_slice()
    }
}

impl TryFrom<&[u8]> for PublicKey {
    type Error = Error;
    fn try_from(bytes: &[u8]) -> Result<Self> {
        let bytes: [u8; Self::BYTES] = bytes.try_into().map_err(|_| Error::InvalidLength {
            what: "public key",
            expected: Self::BYTES,
            actual: bytes.len(),
        })?;
        Ok(Self(cbox::PublicKey::from_bytes_exact(bytes)))
    }
}

impl TryFrom<&signature::PublicKey> for PublicKey {
    type Error = Error;
    fn try_from(pk: &signature::PublicKey) -> Result<Self> {
        pk.to_curve25519()
            .map(|bytes| Self(cbox::PublicKey::from_bytes_exact(bytes)))
    }
}

impl AsRef<[u8]> for PublicKey {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{}", hex::encode(self.as_bytes()))
    }
}

/// A 24-byte `crypto_box` nonce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nonce(cbox::Nonce);

impl Hash for Nonce {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.as_bytes().hash(state);
    }
}

impl Nonce {
    /// Length in bytes of a `crypto_box` nonce.
    pub const BYTES: usize = 24;

    /// Generates a cryptographically secure random nonce.
    #[must_use]
    pub fn random() -> Self {
        crate::ensure_init();
        Nonce(cbox::Nonce::generate())
    }

    /// Generates a cryptographically secure random nonce (alias for [`Self::random`]).
    #[must_use]
    pub fn generate() -> Self {
        Self::random()
    }

    /// Creates an all-zero nonce, matching the Java SDK's `CryptoBox.Nonce.zero()`.
    #[must_use]
    pub const fn zero() -> Self {
        Self(cbox::Nonce::from_bytes_exact([0u8; Self::BYTES]))
    }

    /// Increments this nonce in place as a little-endian integer (`sodium_increment`).
    pub fn increment(&mut self) -> &mut Self {
        crate::ensure_init();
        utils::increment_le(self.0.as_bytes_mut());
        self
    }

    /// Returns a new nonce incremented by one as a little-endian integer, without mutating `self`
    /// (matching the Java SDK's immutable `CryptoBox.Nonce.increment()`).
    #[must_use]
    pub fn next(&self) -> Self {
        let mut next = self.clone();
        next.increment();
        next
    }

    /// Returns the length in bytes of this nonce ([`Self::BYTES`]).
    #[must_use]
    pub const fn size(&self) -> usize {
        Self::BYTES
    }

    /// Returns the raw bytes of this nonce.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes().as_slice()
    }
}

impl TryFrom<&[u8]> for Nonce {
    type Error = Error;
    fn try_from(bytes: &[u8]) -> Result<Self> {
        let bytes: [u8; Self::BYTES] = bytes.try_into().map_err(|_| Error::InvalidLength {
            what: "nonce",
            expected: Self::BYTES,
            actual: bytes.len(),
        })?;
        Ok(Self(cbox::Nonce::from_bytes_exact(bytes)))
    }
}

impl AsRef<[u8]> for Nonce {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl fmt::Display for Nonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{}", hex::encode(self.as_bytes()))
    }
}

/// A Curve25519 (`crypto_box`) key pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPair(PrivateKey, PublicKey);

impl KeyPair {
    /// Length in bytes of a Curve25519 seed.
    pub const SEED_BYTES: usize = 32;

    /// Generates a new random Curve25519 key pair.
    // `Default` is intentionally omitted so key generation never happens implicitly via CSPRNG.
    #[allow(clippy::new_without_default)]
    #[must_use]
    pub fn new() -> Self {
        Self::random()
    }

    /// Generates a new random Curve25519 key pair using libsodium's CSPRNG.
    #[must_use]
    pub fn random() -> Self {
        crate::ensure_init();
        let (pk, sk) = cbox::KeyPair::generate().into_tuple();
        Self(PrivateKey(sk), PublicKey(pk))
    }

    /// Generates a new random Curve25519 key pair (alias for [`Self::random`]).
    #[must_use]
    pub fn generate() -> Self {
        Self::random()
    }

    /// Deterministically derives a Curve25519 key pair from a 32-byte `seed`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLength`] if `seed` is not [`Self::SEED_BYTES`] bytes long, or
    /// [`Error::KeyGenerationFailed`] if key generation fails.
    pub fn try_from_seed(seed: &[u8]) -> Result<Self> {
        if seed.len() != KeyPair::SEED_BYTES {
            return Err(Error::InvalidLength {
                what: "seed",
                expected: KeyPair::SEED_BYTES,
                actual: seed.len(),
            });
        }

        crate::ensure_init();
        let (pk, sk) = cbox::KeyPair::from_seed(seed)
            .map_err(|_| Error::KeyGenerationFailed)?
            .into_tuple();
        Ok(Self(PrivateKey(sk), PublicKey(pk)))
    }

    /// Returns a reference to the private key.
    #[must_use]
    pub const fn private_key(&self) -> &PrivateKey {
        &self.0
    }

    /// Consumes this key pair and returns its private key without cloning.
    #[must_use]
    pub fn into_private_key(self) -> PrivateKey {
        self.0
    }

    /// Returns a reference to the public key.
    #[must_use]
    pub const fn public_key(&self) -> &PublicKey {
        &self.1
    }

    /// Consumes this key pair and returns its public key without cloning.
    #[must_use]
    pub fn into_public_key(self) -> PublicKey {
        self.1
    }

    /// Consumes this key pair and returns `(private_key, public_key)` without cloning.
    #[must_use]
    pub fn into_keys(self) -> (PrivateKey, PublicKey) {
        (self.0, self.1)
    }
}

impl TryFrom<&[u8]> for KeyPair {
    type Error = Error;
    fn try_from(sk: &[u8]) -> Result<Self> {
        let sk = PrivateKey::try_from(sk)?;
        Ok(Self::from(sk))
    }
}

impl From<PrivateKey> for KeyPair {
    fn from(sk: PrivateKey) -> Self {
        crate::ensure_init();
        let pk = curve25519::scalarmult_base(sk.as_bytes())
            .expect("X25519 public key derivation never fails");
        KeyPair(sk, PublicKey(cbox::PublicKey::from_bytes_exact(pk)))
    }
}

impl From<&PrivateKey> for KeyPair {
    fn from(sk: &PrivateKey) -> Self {
        Self::from(sk.clone())
    }
}

impl From<&signature::KeyPair> for KeyPair {
    fn from(kp: &signature::KeyPair) -> Self {
        let sk = PrivateKey::try_from(kp.private_key())
            .expect("Ed25519 to X25519 key conversion never fails");
        Self::from(sk)
    }
}

impl AsRef<PrivateKey> for KeyPair {
    fn as_ref(&self) -> &PrivateKey {
        &self.0
    }
}

impl AsRef<PublicKey> for KeyPair {
    fn as_ref(&self) -> &PublicKey {
        &self.1
    }
}

/// Precomputed shared symmetric key for `crypto_box` (`beforenm` / `afternm`).
///
/// The inner [`libsodium_rs::crypto_box::PrecomputedKey`] zeroes key material automatically on
/// `Drop`.
#[derive(Clone)]
pub struct CryptoBox(cbox::PrecomputedKey);

impl fmt::Debug for CryptoBox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CryptoBox(<redacted>)")
    }
}

impl CryptoBox {
    /// Length in bytes of the precomputed shared key.
    pub const SYMMETRIC_KEY_BYTES: usize = 32;
    /// Length in bytes of the precomputed shared key (Java `CryptoBox.KEY_BYTES` alias).
    pub const KEY_BYTES: usize = Self::SYMMETRIC_KEY_BYTES;
    /// Length in bytes of the Poly1305 authentication tag.
    pub const MAC_BYTES: usize = 16;
    /// The bytes a sealed box adds to the message (32-byte ephemeral public key + 16-byte MAC).
    pub const SEAL_BYTES: usize = 48;

    /// Precomputes the shared key for a peer's public key and our own private key
    /// (`crypto_box_beforenm`), matching Java's `CryptoBox.fromKeys(pk, sk)`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::KeyAgreementFailed`] if key agreement fails.
    pub fn from_keys(pk: &PublicKey, sk: &PrivateKey) -> Result<Self> {
        crate::ensure_init();
        let key = cbox::beforenm(&pk.0, &sk.0).map_err(|_| Error::KeyAgreementFailed)?;
        Ok(Self(key))
    }

    /// Returns the length in bytes of the precomputed shared key ([`Self::SYMMETRIC_KEY_BYTES`]).
    #[must_use]
    pub const fn size(&self) -> usize {
        Self::SYMMETRIC_KEY_BYTES
    }

    /// Returns the raw bytes of the precomputed shared key held by this box, as produced by
    /// libsodium `crypto_box_beforenm`.
    ///
    /// # Security
    ///
    /// The returned slice borrows the raw shared secret of the sender/receiver pair (zeroed
    /// automatically when this `CryptoBox` is dropped). Treat it as sensitive key material: if you
    /// copy it, wipe the copy once done, and prefer deriving purpose-specific subkeys from it (see
    /// [`crate::key_derivation`]) over using it directly for anything other than this box's own
    /// [`Self::encrypt`] / [`Self::decrypt`] operations.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes().as_slice()
    }

    /// Encrypts with an explicit nonce and returns raw ciphertext (`mac || ciphertext`, no nonce
    /// prefix).
    ///
    /// # Errors
    ///
    /// Returns [`Error::LengthOverflow`] on length overflow, or [`Error::EncryptionFailed`] if
    /// encryption fails.
    pub fn encrypt(&self, plain: &[u8], nonce: &Nonce) -> Result<Vec<u8>> {
        plain
            .len()
            .checked_add(CryptoBox::MAC_BYTES)
            .ok_or(Error::LengthOverflow)?;
        crate::ensure_init();
        cbox::seal_afternm(plain, &nonce.0, &self.0).map_err(|_| Error::EncryptionFailed)
    }

    /// Decrypts raw ciphertext (`mac || ciphertext`) with an explicit nonce.
    ///
    /// # Errors
    ///
    /// Returns [`Error::DecryptionFailed`] if `cipher` is shorter than [`Self::MAC_BYTES`] or
    /// authentication/decryption fails.
    pub fn decrypt(&self, cipher: &[u8], nonce: &Nonce) -> Result<Vec<u8>> {
        if cipher.len() < CryptoBox::MAC_BYTES {
            return Err(Error::DecryptionFailed);
        }
        crate::ensure_init();
        cbox::open_afternm(cipher, &nonce.0, &self.0).map_err(|_| Error::DecryptionFailed)
    }

    /// Encrypts `plain` with an explicit `nonce` into `cipher`, returning bytes written.
    ///
    /// # Errors
    ///
    /// Returns [`Error::BufferTooSmall`] if `cipher` is too small, [`Error::LengthOverflow`] if
    /// the length overflows, or [`Error::EncryptionFailed`] if encryption fails.
    pub fn encrypt_into(&self, plain: &[u8], cipher: &mut [u8], nonce: &Nonce) -> Result<usize> {
        let expected_len = plain
            .len()
            .checked_add(CryptoBox::MAC_BYTES)
            .ok_or(Error::LengthOverflow)?;
        if cipher.len() < expected_len {
            return Err(Error::BufferTooSmall {
                required: expected_len,
                actual: cipher.len(),
            });
        }

        let sealed = self.encrypt(plain, nonce)?;
        cipher[..expected_len].copy_from_slice(&sealed);
        Ok(expected_len)
    }

    /// Decrypts `cipher` with an explicit `nonce` into `plain`, returning bytes written.
    ///
    /// # Errors
    ///
    /// Returns [`Error::BufferTooSmall`] if `plain` is too small, or [`Error::DecryptionFailed`]
    /// if `cipher` is shorter than [`Self::MAC_BYTES`] or authentication fails.
    pub fn decrypt_into(&self, cipher: &[u8], plain: &mut [u8], nonce: &Nonce) -> Result<usize> {
        let overhead = CryptoBox::MAC_BYTES;
        if cipher.len() < overhead {
            return Err(Error::DecryptionFailed);
        }
        let expected_len = cipher.len() - overhead;
        if plain.len() < expected_len {
            return Err(Error::BufferTooSmall {
                required: expected_len,
                actual: plain.len(),
            });
        }

        let mut opened = self.decrypt(cipher, nonce)?;
        plain[..expected_len].copy_from_slice(&opened);
        crate::memzero(&mut opened);
        Ok(expected_len)
    }

    /// Encrypts `message` anonymously for `receiver`, as a sealed box.
    ///
    /// # Errors
    ///
    /// Returns [`Error::LengthOverflow`] on length overflow, or [`Error::EncryptionFailed`] if
    /// encryption fails.
    pub fn encrypt_sealed(message: &[u8], receiver: &PublicKey) -> Result<Vec<u8>> {
        message
            .len()
            .checked_add(Self::SEAL_BYTES)
            .ok_or(Error::LengthOverflow)?;
        crate::ensure_init();
        cbox::seal_box(message, &receiver.0).map_err(|_| Error::EncryptionFailed)
    }

    /// Encrypts `message` anonymously for `receiver`, as a sealed box, into `cipher`: only the
    /// receiver can open it, and it does not tell who sent it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::BufferTooSmall`] if `cipher` is too small, [`Error::LengthOverflow`] if
    /// the length overflows, or [`Error::EncryptionFailed`] if encryption fails.
    pub fn encrypt_sealed_into(
        message: &[u8],
        cipher: &mut [u8],
        receiver: &PublicKey,
    ) -> Result<usize> {
        let expected_len = message
            .len()
            .checked_add(Self::SEAL_BYTES)
            .ok_or(Error::LengthOverflow)?;
        if cipher.len() < expected_len {
            return Err(Error::BufferTooSmall {
                required: expected_len,
                actual: cipher.len(),
            });
        }
        let sealed = Self::encrypt_sealed(message, receiver)?;
        cipher[..expected_len].copy_from_slice(&sealed);
        Ok(expected_len)
    }

    /// Opens a sealed box with the receiver's public and private key.
    ///
    /// # Errors
    ///
    /// Returns [`Error::DecryptionFailed`] if `cipher` is shorter than [`Self::SEAL_BYTES`] or
    /// authentication/decryption fails.
    pub fn decrypt_sealed(cipher: &[u8], pk: &PublicKey, sk: &PrivateKey) -> Result<Vec<u8>> {
        if cipher.len() < Self::SEAL_BYTES {
            return Err(Error::DecryptionFailed);
        }
        crate::ensure_init();
        cbox::open_sealed_box(cipher, &pk.0, &sk.0).map_err(|_| Error::DecryptionFailed)
    }

    /// Opens a sealed box with the receiver's public and private key, into `plain`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::BufferTooSmall`] if `plain` is too small, or [`Error::DecryptionFailed`]
    /// if `cipher` is shorter than [`Self::SEAL_BYTES`] or decryption fails.
    pub fn decrypt_sealed_into(
        cipher: &[u8],
        plain: &mut [u8],
        pk: &PublicKey,
        sk: &PrivateKey,
    ) -> Result<usize> {
        if cipher.len() < Self::SEAL_BYTES {
            return Err(Error::DecryptionFailed);
        }
        let expected_len = cipher.len() - Self::SEAL_BYTES;
        if plain.len() < expected_len {
            return Err(Error::BufferTooSmall {
                required: expected_len,
                actual: plain.len(),
            });
        }
        let mut opened = Self::decrypt_sealed(cipher, pk, sk)?;
        plain[..expected_len].copy_from_slice(&opened);
        crate::memzero(&mut opened);
        Ok(expected_len)
    }
}

impl TryFrom<(&PublicKey, &PrivateKey)> for CryptoBox {
    type Error = Error;
    fn try_from(kp: (&PublicKey, &PrivateKey)) -> Result<Self> {
        Self::from_keys(kp.0, kp.1)
    }
}

// ---------------------------------------------------------------------------
// One-shot and sealed-box free functions
// ---------------------------------------------------------------------------

/// Encrypts with an explicit nonce and returns raw ciphertext (`mac || ciphertext`, no nonce
/// prefix).
///
/// # Errors
///
/// Returns [`Error::LengthOverflow`] on length overflow, or [`Error::EncryptionFailed`] if
/// encryption fails.
pub fn encrypt(
    plain: &[u8],
    nonce: &Nonce,
    pk: &PublicKey,
    sk: &PrivateKey,
) -> Result<Vec<u8>> {
    plain
        .len()
        .checked_add(CryptoBox::MAC_BYTES)
        .ok_or(Error::LengthOverflow)?;
    crate::ensure_init();
    cbox::seal(plain, &nonce.0, &pk.0, &sk.0).map_err(|_| Error::EncryptionFailed)
}

/// Decrypts raw ciphertext (`mac || ciphertext`) with an explicit nonce.
///
/// # Errors
///
/// Returns [`Error::DecryptionFailed`] if `cipher` is shorter than [`CryptoBox::MAC_BYTES`] or
/// authentication/decryption fails.
pub fn decrypt(
    cipher: &[u8],
    nonce: &Nonce,
    pk: &PublicKey,
    sk: &PrivateKey,
) -> Result<Vec<u8>> {
    if cipher.len() < CryptoBox::MAC_BYTES {
        return Err(Error::DecryptionFailed);
    }
    crate::ensure_init();
    cbox::open(cipher, &nonce.0, &pk.0, &sk.0).map_err(|_| Error::DecryptionFailed)
}

/// Encrypts `plain` with an explicit `nonce` and key pair into `cipher`, returning bytes written.
///
/// # Errors
///
/// Returns [`Error::BufferTooSmall`] if `cipher` is too small, [`Error::LengthOverflow`] if the
/// length overflows, or [`Error::EncryptionFailed`] if encryption fails.
pub fn encrypt_into(
    plain: &[u8],
    cipher: &mut [u8],
    nonce: &Nonce,
    pk: &PublicKey,
    sk: &PrivateKey,
) -> Result<usize> {
    let expected_len = plain
        .len()
        .checked_add(CryptoBox::MAC_BYTES)
        .ok_or(Error::LengthOverflow)?;
    if cipher.len() < expected_len {
        return Err(Error::BufferTooSmall {
            required: expected_len,
            actual: cipher.len(),
        });
    }

    let sealed = encrypt(plain, nonce, pk, sk)?;
    cipher[..expected_len].copy_from_slice(&sealed);
    Ok(expected_len)
}

/// Decrypts `cipher` with an explicit `nonce` and key pair into `plain`, returning bytes written.
///
/// # Errors
///
/// Returns [`Error::BufferTooSmall`] if `plain` is too small, or [`Error::DecryptionFailed`] if
/// `cipher` is shorter than [`CryptoBox::MAC_BYTES`] or decryption fails.
pub fn decrypt_into(
    cipher: &[u8],
    plain: &mut [u8],
    nonce: &Nonce,
    pk: &PublicKey,
    sk: &PrivateKey,
) -> Result<usize> {
    let overhead = CryptoBox::MAC_BYTES;
    if cipher.len() < overhead {
        return Err(Error::DecryptionFailed);
    }
    let expected_len = cipher.len() - overhead;
    if plain.len() < expected_len {
        return Err(Error::BufferTooSmall {
            required: expected_len,
            actual: plain.len(),
        });
    }

    let mut opened = decrypt(cipher, nonce, pk, sk)?;
    plain[..expected_len].copy_from_slice(&opened);
    crate::memzero(&mut opened);
    Ok(expected_len)
}

/// Encrypts `message` anonymously for `receiver`, as a sealed box.
///
/// # Errors
///
/// Returns [`Error::LengthOverflow`] on length overflow, or [`Error::EncryptionFailed`] if
/// encryption fails.
pub fn encrypt_sealed(message: &[u8], receiver: &PublicKey) -> Result<Vec<u8>> {
    CryptoBox::encrypt_sealed(message, receiver)
}

/// Encrypts `message` anonymously for `receiver`, as a sealed box, into `cipher`.
///
/// # Errors
///
/// Returns [`Error::BufferTooSmall`] if `cipher` is too small, [`Error::LengthOverflow`] if the
/// length overflows, or [`Error::EncryptionFailed`] if encryption fails.
pub fn encrypt_sealed_into(
    message: &[u8],
    cipher: &mut [u8],
    receiver: &PublicKey,
) -> Result<usize> {
    CryptoBox::encrypt_sealed_into(message, cipher, receiver)
}

/// Opens a sealed box with the receiver's public and private key.
///
/// # Errors
///
/// Returns [`Error::DecryptionFailed`] if `cipher` is shorter than [`CryptoBox::SEAL_BYTES`] or
/// authentication/decryption fails.
pub fn decrypt_sealed(cipher: &[u8], pk: &PublicKey, sk: &PrivateKey) -> Result<Vec<u8>> {
    CryptoBox::decrypt_sealed(cipher, pk, sk)
}

/// Opens a sealed box with the receiver's public and private key, into `plain`.
///
/// # Errors
///
/// Returns [`Error::BufferTooSmall`] if `plain` is too small, or [`Error::DecryptionFailed`] if
/// `cipher` is shorter than [`CryptoBox::SEAL_BYTES`] or decryption fails.
pub fn decrypt_sealed_into(
    cipher: &[u8],
    plain: &mut [u8],
    pk: &PublicKey,
    sk: &PrivateKey,
) -> Result<usize> {
    CryptoBox::decrypt_sealed_into(cipher, plain, pk, sk)
}
