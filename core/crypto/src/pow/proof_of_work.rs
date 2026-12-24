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

//! The registration proof of work: an [`equihash`] puzzle bound to a super node and an identity,
//! with an effort target.
//!
//! `seed = superNodeId(32) || pubkey(32) || challengeNonce(32)`; each attempt solves the puzzle for
//! `seed || powNonce(8, big-endian)`, and a solution counts when
//! `Blake2b-256(seed || powNonce || encode(solution))` has at least `effort` leading zero bits.

use blake2b_simd::Params;

use super::equihash;
use crate::{Error, Result};

/// The byte length of each identifier that composes the seed.
pub const ID_BYTES: usize = 32;
/// The byte length of the seed: `superNodeId || pubkey || challengeNonce`.
pub const SEED_BYTES: usize = ID_BYTES * 3;
/// The byte length of the effort hash (Blake2b-256).
pub const EFFORT_HASH_BYTES: usize = 32;

/// A proof of work found: the winning nonce and its Equihash solution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Solution {
    /// The winning 64-bit proof-of-work nonce.
    pub pow_nonce: u64,
    /// The `2^k` Equihash solution indices in canonical order.
    pub indices: Vec<u32>,
}

/// The puzzle seed for a super node, an identity's public key and a challenge nonce.
///
/// # Errors
///
/// Returns [`Error::InvalidLength`] if any input slice is not [`ID_BYTES`] bytes long.
pub fn seed(
    super_node_id: &[u8],
    pubkey: &[u8],
    challenge_nonce: &[u8],
) -> Result<[u8; SEED_BYTES]> {
    require_length(super_node_id, "superNodeId")?;
    require_length(pubkey, "pubkey")?;
    require_length(challenge_nonce, "challengeNonce")?;
    let mut seed = [0u8; SEED_BYTES];
    seed[..ID_BYTES].copy_from_slice(super_node_id);
    seed[ID_BYTES..ID_BYTES * 2].copy_from_slice(pubkey);
    seed[ID_BYTES * 2..].copy_from_slice(challenge_nonce);
    Ok(seed)
}

// The per-attempt Equihash input: seed || powNonce (8 bytes, big-endian).
fn puzzle_input(seed: &[u8], pow_nonce: u64) -> [u8; SEED_BYTES + 8] {
    let mut input = [0u8; SEED_BYTES + 8];
    input[..SEED_BYTES].copy_from_slice(seed);
    input[SEED_BYTES..].copy_from_slice(&pow_nonce.to_be_bytes());
    input
}

/// The message an identity signs to bind its key to a solution:
/// `superNodeId || pubkey || challengeNonce || powNonce || effort(4, big-endian)`.
#[must_use]
pub fn signing_message(
    super_node_id: &[u8],
    pubkey: &[u8],
    challenge_nonce: &[u8],
    pow_nonce: &[u8],
    effort: u32,
) -> Vec<u8> {
    [
        super_node_id,
        pubkey,
        challenge_nonce,
        pow_nonce,
        &effort.to_be_bytes(),
    ]
    .concat()
}

/// A nonce as 8 big-endian bytes, its wire form.
#[must_use]
pub const fn encode_nonce(pow_nonce: u64) -> [u8; 8] {
    pow_nonce.to_be_bytes()
}

/// The effort hash of a candidate: `Blake2b-256(seed || powNonce || encode(solution))`.
#[must_use]
pub fn effort_hash(seed: &[u8], pow_nonce: u64, indices: &[u32]) -> [u8; EFFORT_HASH_BYTES] {
    let mut state = Params::new().hash_length(EFFORT_HASH_BYTES).to_state();
    state.update(seed);
    state.update(&pow_nonce.to_be_bytes());
    for index in indices {
        state.update(&index.to_be_bytes());
    }
    state
        .finalize()
        .as_bytes()
        .try_into()
        .expect("the Blake2b hash length is fixed")
}

/// Whether a hash has at least `effort` leading zero bits.
#[must_use]
pub fn meets_effort(hash: &[u8], effort: u32) -> bool {
    leading_zero_bits(hash) >= effort
}

/// The number of leading zero bits of `hash`, big-endian.
#[must_use]
pub fn leading_zero_bits(hash: &[u8]) -> u32 {
    let mut count = 0;
    for &byte in hash {
        count += byte.leading_zeros();
        if byte != 0 {
            break;
        }
    }
    count
}

/// Searches for a proof of work meeting both the puzzle and the effort target, trying up to
/// `max_pow_nonces` nonces. This is the memory-hard, slow part. `None` when the budget runs out.
///
/// # Errors
///
/// Returns [`Error::InvalidLength`] if `seed` is not [`SEED_BYTES`] bytes,
/// [`Error::InvalidInput`] if `(n, k)` is invalid or exceeds the solver memory cap, or
/// [`Error::SolverOverflow`] if an intermediate Equihash list overflows.
pub fn solve(
    seed: &[u8],
    n: u32,
    k: u32,
    effort: u32,
    max_pow_nonces: u64,
) -> Result<Option<Solution>> {
    if seed.len() != SEED_BYTES {
        return Err(Error::InvalidLength {
            what: "seed",
            expected: SEED_BYTES,
            actual: seed.len(),
        });
    }
    equihash::collision_bits(n, k)?; // validate the parameters early
    for pow_nonce in 0..max_pow_nonces {
        let input = puzzle_input(seed, pow_nonce);
        for indices in equihash::solve(&input, n, k)? {
            if effort == 0 || meets_effort(&effort_hash(seed, pow_nonce, &indices), effort) {
                return Ok(Some(Solution { pow_nonce, indices }));
            }
        }
    }
    Ok(None)
}

/// Verifies a proof of work: a valid Equihash solution for `seed || powNonce` whose effort hash
/// meets the effort target.
#[must_use]
pub fn verify(
    seed: &[u8],
    n: u32,
    k: u32,
    effort: u32,
    pow_nonce: u64,
    indices: &[u32],
) -> bool {
    if seed.len() != SEED_BYTES {
        return false;
    }
    if equihash::collision_bits(n, k).is_err() || indices.len() != equihash::solution_length(k) {
        return false;
    }
    // Check the single effort hash before computing 2^k Equihash leaf hashes.
    if effort > 0 && !meets_effort(&effort_hash(seed, pow_nonce, indices), effort) {
        return false;
    }
    let input = puzzle_input(seed, pow_nonce);
    equihash::verify(&input, n, k, indices)
}

fn require_length(value: &[u8], name: &'static str) -> Result<()> {
    if value.len() != ID_BYTES {
        return Err(Error::InvalidLength {
            what: name,
            expected: ID_BYTES,
            actual: value.len(),
        });
    }
    Ok(())
}
