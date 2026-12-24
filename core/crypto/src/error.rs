// Copyright (c) 2026 -      bosonnetwork.io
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

use std::fmt;

/// Result alias for `boson-crypto` operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Error returned by `boson-crypto` operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// Underlying cryptographic library initialization failed.
    InitFailed,
    /// Input byte slice or decoded value did not match the required fixed length.
    InvalidLength {
        /// Name of the input that failed validation.
        what: &'static str,
        /// Required length in bytes.
        expected: usize,
        /// Actual length in bytes.
        actual: usize,
    },
    /// Input length fell outside the allowed inclusive byte range.
    InvalidLengthRange {
        /// Name of the input that failed validation.
        what: &'static str,
        /// Minimum allowed length in bytes.
        min: usize,
        /// Maximum allowed length in bytes.
        max: usize,
        /// Actual length in bytes.
        actual: usize,
    },
    /// Caller-provided output buffer was smaller than required.
    BufferTooSmall {
        /// Minimum output buffer length in bytes.
        required: usize,
        /// Provided output buffer length in bytes.
        actual: usize,
    },
    /// Message or output size arithmetic overflowed `usize`.
    LengthOverflow,
    /// Text or binary encoding was malformed (for example hex, Base58, or packed solution bytes).
    InvalidEncoding(&'static str),
    /// Caller supplied an invalid algorithm parameter or argument.
    InvalidInput(&'static str),
    /// Embedded Ed25519 public key half did not match the seed half.
    KeyMismatch,
    /// Deterministic or native key generation failed.
    KeyGenerationFailed,
    /// Ed25519 to X25519 key conversion failed.
    KeyConversionFailed,
    /// X25519 key agreement (`beforenm`) failed.
    KeyAgreementFailed,
    /// Key derivation (`crypto_kdf`) failed.
    KeyDerivationFailed,
    /// Signature creation failed.
    SigningFailed,
    /// Authenticated or sealed encryption failed.
    EncryptionFailed,
    /// Authenticated or sealed decryption failed (truncated input, wrong key/nonce, or bad MAC).
    DecryptionFailed,
    /// Attempted to push to or pull from a secret stream that is already complete.
    StreamComplete,
    /// Intermediate Wagner Equihash list exceeded the solver memory guard.
    SolverOverflow,
    /// No registration proof of work was found within the configured nonce budget.
    NoSolution,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InitFailed => f.write_str("libsodium initialization failed"),
            Self::InvalidLength {
                what,
                expected,
                actual,
            } => write!(
                f,
                "invalid {what} length: expected {expected} bytes, got {actual}"
            ),
            Self::InvalidLengthRange {
                what,
                min,
                max,
                actual,
            } => write!(
                f,
                "invalid {what} length: expected {min}..={max} bytes, got {actual}"
            ),
            Self::BufferTooSmall { required, actual } => write!(
                f,
                "output buffer too small: need {required} bytes, got {actual}"
            ),
            Self::LengthOverflow => f.write_str("length arithmetic overflow"),
            Self::InvalidEncoding(reason) => write!(f, "invalid encoding: {reason}"),
            Self::InvalidInput(reason) => write!(f, "invalid parameter: {reason}"),
            Self::KeyMismatch => {
                f.write_str("Ed25519 private key seed and public key halves do not match")
            }
            Self::KeyGenerationFailed => f.write_str("key generation failed"),
            Self::KeyConversionFailed => f.write_str("key conversion failed"),
            Self::KeyAgreementFailed => f.write_str("key agreement failed"),
            Self::KeyDerivationFailed => f.write_str("key derivation failed"),
            Self::SigningFailed => f.write_str("signing failed"),
            Self::EncryptionFailed => f.write_str("encryption failed"),
            Self::DecryptionFailed => f.write_str("decryption failed"),
            Self::StreamComplete => f.write_str("secret stream is already complete"),
            Self::SolverOverflow => f.write_str("Equihash intermediate list overflow"),
            Self::NoSolution => f.write_str("no proof of work found within nonce budget"),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_is_copy_non_dropping_and_formats_cleanly() {
        assert!(!std::mem::needs_drop::<Error>());

        let err = Error::InvalidLength {
            what: "seed",
            expected: 32,
            actual: 16,
        };
        let copy = err;
        assert_eq!(err, copy);
        assert_eq!(err.to_string(), "invalid seed length: expected 32 bytes, got 16");

        let range = Error::InvalidLengthRange {
            what: "subkey",
            min: 16,
            max: 64,
            actual: 8,
        };
        assert_eq!(
            range.to_string(),
            "invalid subkey length: expected 16..=64 bytes, got 8"
        );

        let buf = Error::BufferTooSmall {
            required: 48,
            actual: 10,
        };
        assert_eq!(buf.to_string(), "output buffer too small: need 48 bytes, got 10");

        let boxed: Box<dyn std::error::Error + Send + Sync + 'static> = Box::new(Error::NoSolution);
        assert_eq!(boxed.downcast_ref::<Error>(), Some(&Error::NoSolution));
    }
}
