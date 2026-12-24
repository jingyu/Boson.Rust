# `core/crypto/src/signature.rs`

The `signature` module wraps libsodium Ed25519 signing primitives and provides the identity key material used throughout Boson.

## Main types

| Type | Size | Purpose |
| --- | ---: | --- |
| `PrivateKey` | 64 bytes | Ed25519 private key (`seed \|\| public key`) used to sign data. |
| `PublicKey` | 32 bytes | Ed25519 public key used to verify signatures. |
| `KeyPair` | private + public | Convenience wrapper for an Ed25519 private/public key pair. |
| `Signature` | 64 bytes output | Namespace grouping `Signature::BYTES` and one-shot signing/verifying helpers. |

`PrivateKey` (and therefore `KeyPair`) wraps `libsodium_rs::crypto_sign::SecretKey` and zeroes secret key material automatically on `Drop`. `PrivateKey` uses constant-time equality (`sodium_memcmp`) and validates that the embedded public key half matches the seed when parsed from raw bytes, hex, or Base58.

## Key creation and parsing

Use `KeyPair::random()` for new persistent identities and `KeyPair::try_from_seed()` for deterministic test vectors or reproducible identities.

```rust
use boson::signature::KeyPair;

let keypair = KeyPair::random();
let public_key = keypair.public_key();
let private_key = keypair.private_key();
```

`PrivateKey` and `PublicKey` accept:

- `0x`- or `0X`-prefixed hex strings (or bare hex via `try_from_hexstr`).
- Base58 strings (via `FromStr` / `TryFrom<&str>` without `0x`, or `try_from_base58`).
- Raw byte slices of exact key length (`PrivateKey::BYTES` or `PublicKey::BYTES`).

```rust
use boson::signature::{KeyPair, PrivateKey};

let private_key = PrivateKey::try_from("0x...")?;
let keypair = KeyPair::from(private_key);
```

## One-shot signing and verification

Whole messages are signed at once (there is deliberately no streaming signer, as libsodium's multi-part API computes Ed25519ph, which is incompatible with the Java SDK's Ed25519 signatures).

```rust
use boson::signature;

let sig = signature::sign(b"hello", keypair.private_key())?;
let verified = signature::verify(b"hello", &sig, keypair.public_key());
assert!(verified);
```

`PrivateKey::sign()`, `Signature::sign()`, and `signature::sign()` return a fixed-size `[u8; Signature::BYTES]` without heap allocation. `PublicKey::verify()` returns `false` for wrong-length signatures, matching the Java SDK's fail-closed behavior.

## Key derivation

Subkeys can be derived from a `PrivateKey` or `KeyPair` using an 8-byte KDF context or a string context:

```rust
let child = keypair.derive_with_context(1, "boson-subkey")?;
```

## Error behavior

The module returns the crate-level `Copy` enum `boson_crypto::Error` (via `boson_crypto::Result<T>`):

- `Error::InvalidLength` / `Error::InvalidEncoding` / `Error::KeyMismatch` for malformed input sizes, invalid encoded strings, or mismatched `seed || pk` halves.
- `Error::KeyGenerationFailed` / `Error::KeyDerivationFailed` / `Error::SigningFailed` for cryptographic operation failures.
