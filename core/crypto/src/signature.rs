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

//! Ed25519 signatures, as the Java SDK makes them: a whole message is signed at once.
//!
//! Sign with [`PrivateKey::sign`] and verify with [`PublicKey::verify`], or use [`Signature`],
//! which groups the signature size and the same operations as the Java SDK's `Signature` does.
//!
//! There is deliberately no streaming signer: libsodium's multi-part API computes Ed25519ph, and
//! Ed25519ph(m) is not Ed25519(SHA512(m)), so its signatures would not verify with the Java SDK.

use std::{
    fmt,
    hash::{Hash, Hasher},
    str::FromStr,
};

use bs58::decode;
use hex::FromHexError;
use libsodium_rs::crypto_sign as sign;
use static_assertions::const_assert;

use crate::{Error, Result};

const_assert!(PrivateKey::BYTES == sign::SECRETKEYBYTES);
const_assert!(PublicKey::BYTES == sign::PUBLICKEYBYTES);
const_assert!(KeyPair::SEED_BYTES == sign::SEEDBYTES);
const_assert!(Signature::BYTES == sign::BYTES);

/// An Ed25519 private key in libsodium's 64-byte layout (`seed || public key`).
///
/// The inner [`libsodium_rs::crypto_sign::SecretKey`] zeroes key material automatically on `Drop`.
#[derive(Clone)]
pub struct PrivateKey(sign::SecretKey);

impl PartialEq for PrivateKey {
    fn eq(&self, other: &Self) -> bool {
        crate::constant_time_eq(self.0.as_bytes(), other.0.as_bytes())
    }
}

impl Eq for PrivateKey {}

impl PrivateKey {
    /// Length in bytes of an Ed25519 private key (`seed || public key`).
    pub const BYTES: usize = 64;

    fn from_bytes(bytes: &[u8; Self::BYTES]) -> Result<Self> {
        let kp = KeyPair::try_from_seed(&bytes[..KeyPair::SEED_BYTES])?;
        if kp.public_key().as_bytes() != &bytes[KeyPair::SEED_BYTES..] {
            return Err(Error::KeyMismatch);
        }
        Ok(kp.into_private_key())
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

    /// Returns a copy of the 32-byte Ed25519 seed embedded in this private key.
    ///
    /// # Security
    ///
    /// The returned array is a plain stack copy of raw secret key material and is **not**
    /// automatically zeroed on drop. Callers should wipe it in place (for example via
    /// `libsodium_rs::utils::memzero` or `zeroize`) as soon as it is no longer needed.
    #[must_use]
    pub fn seed(&self) -> [u8; 32] {
        self.0.as_bytes()[..KeyPair::SEED_BYTES]
            .try_into()
            .expect("Ed25519 seed is always 32 bytes")
    }

    /// Converts this Ed25519 private key into the corresponding Curve25519 private key bytes.
    pub(crate) fn to_curve25519(&self) -> Result<[u8; 32]> {
        crate::ensure_init();
        sign::ed25519_sk_to_curve25519(&self.0).map_err(|_| Error::KeyConversionFailed)
    }

    /// Creates a private key from an Ed25519 seed.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLength`] if `seed` is not [`KeyPair::SEED_BYTES`] bytes long, or
    /// [`Error::KeyGenerationFailed`] if key generation fails.
    pub fn from_seed(seed: &[u8]) -> Result<Self> {
        KeyPair::try_from_seed(seed).map(KeyPair::into_private_key)
    }

    /// Derives a subkey with an 8-byte KDF context.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLength`] if `context` is not 8 bytes long, or
    /// [`Error::KeyDerivationFailed`] / [`Error::KeyGenerationFailed`] if key derivation fails.
    pub fn derive(&self, sub_key_id: u64, context: &[u8]) -> Result<Self> {
        let mut sub_seed = crate::key_derivation::derive_key(
            &self.0.as_bytes()[..KeyPair::SEED_BYTES],
            sub_key_id,
            context,
            KeyPair::SEED_BYTES,
        )?;
        let derived = Self::from_seed(&sub_seed);
        crate::memzero(&mut sub_seed);
        derived
    }

    /// Derives a subkey from a string context.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidInput`] if `context` is empty, or
    /// [`Error::KeyDerivationFailed`] / [`Error::KeyGenerationFailed`] if key derivation fails.
    pub fn derive_with_context(&self, sub_key_id: u64, context: &str) -> Result<Self> {
        let context = crate::key_derivation::context_bytes(context)?;
        self.derive(sub_key_id, &context)
    }

    /// Signs `data` and returns the detached signature as a fixed-size byte array.
    ///
    /// # Errors
    ///
    /// Returns [`Error::SigningFailed`] if signing fails.
    pub fn sign(&self, data: &[u8]) -> Result<[u8; Signature::BYTES]> {
        crate::ensure_init();
        sign::sign_detached(data, &self.0).map_err(|_| Error::SigningFailed)
    }

    /// Encodes this private key as Base58.
    #[must_use]
    pub fn to_base58(&self) -> String {
        bs58::encode(self.as_bytes())
            .with_alphabet(bs58::Alphabet::DEFAULT)
            .into_string()
    }

    /// Encodes this private key as a `0x`-prefixed lowercase hexadecimal string.
    #[must_use]
    pub fn to_hexstr(&self) -> String {
        format!("0x{}", hex::encode(self.as_bytes()))
    }

    /// Parses a private key from a hexadecimal string (`0x` or `0X` prefix optional).
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidEncoding`] if `input` is not valid 64-byte hex, or
    /// [`Error::KeyMismatch`] if the embedded public key does not match the seed.
    pub fn try_from_hexstr(input: &str) -> Result<Self> {
        let input = input
            .strip_prefix("0x")
            .or_else(|| input.strip_prefix("0X"))
            .unwrap_or(input);
        let mut bytes = [0u8; Self::BYTES];
        if let Err(e) = hex::decode_to_slice(input, &mut bytes[..]) {
            crate::memzero(&mut bytes);
            return Err(match e {
                FromHexError::InvalidHexCharacter { .. } => {
                    Error::InvalidEncoding("invalid hex character")
                }
                FromHexError::OddLength => Error::InvalidEncoding("odd hex string length"),
                FromHexError::InvalidStringLength => {
                    Error::InvalidEncoding("invalid hex string length")
                }
            });
        }
        let result = Self::from_bytes(&bytes);
        crate::memzero(&mut bytes);
        result
    }

    /// Parses a private key from a Base58 string.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidEncoding`] if `input` is not valid Base58, [`Error::InvalidLength`]
    /// if the decoded key is not 64 bytes, or [`Error::KeyMismatch`] if the embedded public key
    /// does not match the seed.
    pub fn try_from_base58(input: &str) -> Result<Self> {
        let mut bytes = [0u8; Self::BYTES];
        let len = match bs58::decode(input)
            .with_alphabet(bs58::Alphabet::DEFAULT)
            .onto(&mut bytes[..])
        {
            Ok(len) => len,
            Err(e) => {
                crate::memzero(&mut bytes);
                return Err(match e {
                    decode::Error::BufferTooSmall => {
                        Error::InvalidEncoding("invalid Base58 string length")
                    }
                    decode::Error::InvalidCharacter { .. } => {
                        Error::InvalidEncoding("invalid Base58 character")
                    }
                    _ => Error::InvalidEncoding("invalid Base58"),
                });
            }
        };
        if len != Self::BYTES {
            crate::memzero(&mut bytes);
            return Err(Error::InvalidLength {
                what: "private key",
                expected: Self::BYTES,
                actual: len,
            });
        }
        let result = Self::from_bytes(&bytes);
        crate::memzero(&mut bytes);
        result
    }
}

impl TryFrom<&[u8]> for PrivateKey {
    type Error = Error;
    fn try_from(bytes: &[u8]) -> Result<Self> {
        let bytes: &[u8; Self::BYTES] = bytes.try_into().map_err(|_| Error::InvalidLength {
            what: "private key",
            expected: Self::BYTES,
            actual: bytes.len(),
        })?;
        Self::from_bytes(bytes)
    }
}

impl TryFrom<&str> for PrivateKey {
    type Error = Error;
    fn try_from(input: &str) -> Result<Self> {
        input.parse()
    }
}

impl FromStr for PrivateKey {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        if s.starts_with("0x") || s.starts_with("0X") {
            Self::try_from_hexstr(s)
        } else {
            Self::try_from_base58(s)
        }
    }
}

impl AsRef<[u8]> for PrivateKey {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

// Private keys never print: to_hexstr() and to_base58() show one on purpose.
impl fmt::Display for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Signature::PrivateKey(<redacted>)")
    }
}

/// An Ed25519 public key (32 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey(sign::PublicKey);

impl Hash for PublicKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.as_bytes().hash(state);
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
        Ok(Self(sign::PublicKey::from(bytes)))
    }
}

impl TryFrom<&str> for PublicKey {
    type Error = Error;
    fn try_from(input: &str) -> Result<Self> {
        input.parse()
    }
}

impl PublicKey {
    /// Length in bytes of an Ed25519 public key.
    pub const BYTES: usize = 32;

    /// Derives the public key corresponding to `sk`.
    #[must_use]
    pub fn from_private_key(sk: &PrivateKey) -> Self {
        let bytes: [u8; Self::BYTES] = sk.as_bytes()[KeyPair::SEED_BYTES..]
            .try_into()
            .expect("Ed25519 public key half is always 32 bytes");
        Self(sign::PublicKey::from(bytes))
    }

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

    /// Converts this Ed25519 public key into the corresponding Curve25519 public key bytes.
    pub(crate) fn to_curve25519(&self) -> Result<[u8; 32]> {
        crate::ensure_init();
        sign::ed25519_pk_to_curve25519(&self.0).map_err(|_| Error::KeyConversionFailed)
    }

    /// Encodes this public key as Base58.
    #[must_use]
    pub fn to_base58(&self) -> String {
        bs58::encode(self.as_bytes())
            .with_alphabet(bs58::Alphabet::DEFAULT)
            .into_string()
    }

    /// Encodes this public key as a `0x`-prefixed lowercase hexadecimal string.
    #[must_use]
    pub fn to_hexstr(&self) -> String {
        format!("0x{}", hex::encode(self.as_bytes()))
    }

    /// Parses a public key from a hexadecimal string (`0x` or `0X` prefix optional).
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidEncoding`] if `input` is not valid 32-byte hexadecimal text.
    pub fn try_from_hexstr(input: &str) -> Result<Self> {
        let input = input
            .strip_prefix("0x")
            .or_else(|| input.strip_prefix("0X"))
            .unwrap_or(input);
        let mut bytes = [0u8; Self::BYTES];
        hex::decode_to_slice(input, &mut bytes[..]).map_err(|e| match e {
            FromHexError::InvalidHexCharacter { .. } => {
                Error::InvalidEncoding("invalid hex character")
            }
            FromHexError::OddLength => Error::InvalidEncoding("odd hex string length"),
            FromHexError::InvalidStringLength => {
                Error::InvalidEncoding("invalid hex string length")
            }
        })?;
        Ok(Self(sign::PublicKey::from(bytes)))
    }

    /// Parses a public key from a Base58 string.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidEncoding`] if `input` is not valid Base58, or
    /// [`Error::InvalidLength`] if the decoded key is not 32 bytes.
    pub fn try_from_base58(input: &str) -> Result<Self> {
        let mut bytes = [0u8; Self::BYTES];
        let len = bs58::decode(input)
            .with_alphabet(bs58::Alphabet::DEFAULT)
            .onto(&mut bytes[..])
            .map_err(|e| match e {
                decode::Error::BufferTooSmall => {
                    Error::InvalidEncoding("invalid Base58 string length")
                }
                decode::Error::InvalidCharacter { .. } => {
                    Error::InvalidEncoding("invalid Base58 character")
                }
                _ => Error::InvalidEncoding("invalid Base58"),
            })?;
        if len != Self::BYTES {
            return Err(Error::InvalidLength {
                what: "public key",
                expected: Self::BYTES,
                actual: len,
            });
        }
        Ok(Self(sign::PublicKey::from(bytes)))
    }

    /// Verifies a detached Ed25519 signature over `data`.
    ///
    /// Returns `false` for wrong-length signatures, matching the Java SDK's fail-closed behavior
    /// for untrusted input.
    #[must_use]
    pub fn verify(&self, data: &[u8], signature: &[u8]) -> bool {
        let Ok(signature): std::result::Result<&[u8; Signature::BYTES], _> = signature.try_into()
        else {
            return false;
        };

        crate::ensure_init();
        sign::verify_detached(signature, data, &self.0)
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

impl FromStr for PublicKey {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        if s.starts_with("0x") || s.starts_with("0X") {
            Self::try_from_hexstr(s)
        } else {
            Self::try_from_base58(s)
        }
    }
}

/// An Ed25519 signing key pair.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyPair(PrivateKey, PublicKey);

impl KeyPair {
    /// Length in bytes of an Ed25519 seed.
    pub const SEED_BYTES: usize = 32;

    /// Generates a new random Ed25519 key pair.
    // `Default` is intentionally omitted so key generation never happens implicitly via CSPRNG.
    #[allow(clippy::new_without_default)]
    #[must_use]
    pub fn new() -> Self {
        Self::random()
    }

    /// Generates a new random Ed25519 key pair using libsodium's CSPRNG.
    #[must_use]
    pub fn random() -> Self {
        crate::ensure_init();
        let (pk, sk) = sign::KeyPair::generate()
            .expect("Ed25519 key generation never fails")
            .into_tuple();
        Self(PrivateKey(sk), PublicKey(pk))
    }

    /// Generates a new random Ed25519 key pair (alias for [`Self::random`]).
    #[must_use]
    pub fn generate() -> Self {
        Self::random()
    }

    /// Deterministically derives an Ed25519 key pair from a 32-byte `seed`.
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
        let (pk, sk) = sign::KeyPair::from_seed(seed)
            .map_err(|_| Error::KeyGenerationFailed)?
            .into_tuple();
        Ok(Self(PrivateKey(sk), PublicKey(pk)))
    }

    /// Derives a child key pair with an 8-byte KDF context.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLength`] if `context` is not 8 bytes long, or
    /// [`Error::KeyDerivationFailed`] / [`Error::KeyGenerationFailed`] if key derivation fails.
    pub fn derive(&self, sub_key_id: u64, context: &[u8]) -> Result<Self> {
        let mut sub_seed = crate::key_derivation::derive_key(
            &self.0.as_bytes()[..Self::SEED_BYTES],
            sub_key_id,
            context,
            Self::SEED_BYTES,
        )?;
        let derived = Self::try_from_seed(&sub_seed);
        crate::memzero(&mut sub_seed);
        derived
    }

    /// Derives a child key pair from a string context.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidInput`] if `context` is empty, or
    /// [`Error::KeyDerivationFailed`] / [`Error::KeyGenerationFailed`] if key derivation fails.
    pub fn derive_with_context(&self, sub_key_id: u64, context: &str) -> Result<Self> {
        let context = crate::key_derivation::context_bytes(context)?;
        self.derive(sub_key_id, &context)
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
        Ok(KeyPair::from(sk))
    }
}

impl From<&PrivateKey> for KeyPair {
    fn from(sk: &PrivateKey) -> Self {
        let pk = PublicKey::from_private_key(sk);
        KeyPair(sk.clone(), pk)
    }
}

impl From<PrivateKey> for KeyPair {
    fn from(sk: PrivateKey) -> Self {
        let pk = PublicKey::from_private_key(&sk);
        KeyPair(sk, pk)
    }
}

impl FromStr for KeyPair {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let sk = PrivateKey::try_from(s)?;
        Ok(KeyPair::from(sk))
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

/// Ed25519 signatures, as the Java SDK's `Signature`: the signature size and one-shot signing and
/// verifying. It is never instantiated.
pub enum Signature {}

impl Signature {
    /// Length in bytes of a detached Ed25519 signature.
    pub const BYTES: usize = 64;

    /// Signs `message` with `key` and returns the fixed-size detached signature.
    ///
    /// # Errors
    ///
    /// Returns [`Error::SigningFailed`] if signing fails.
    pub fn sign(message: &[u8], key: &PrivateKey) -> Result<[u8; Self::BYTES]> {
        key.sign(message)
    }

    /// Verifies `signature` of `message` with `key`.
    #[must_use]
    pub fn verify(message: &[u8], signature: &[u8], key: &PublicKey) -> bool {
        key.verify(message, signature)
    }
}

/// Signs `data` in one shot and returns the fixed-size detached signature.
///
/// # Errors
///
/// Returns [`Error::SigningFailed`] if signing fails.
pub fn sign(data: &[u8], sk: &PrivateKey) -> Result<[u8; Signature::BYTES]> {
    sk.sign(data)
}

/// Verifies a one-shot signature of `data`.
#[must_use]
pub fn verify(data: &[u8], signature: &[u8], pk: &PublicKey) -> bool {
    pk.verify(data, signature)
}
