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

//! The client side of the registration proof of work: solve a challenge and sign the result, then
//! submit the fields with the registration request.

use super::proof_of_work;
use crate::{signature::KeyPair, Error, Result};

/// The solved and signed fields a client attaches to its registration request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    /// The proof-of-work nonce, 8 bytes big-endian.
    pub pow_nonce: [u8; 8],
    /// The Equihash solution indices.
    pub solution: Vec<u32>,
    /// The identity's signature over the registration signing message.
    pub signature: Vec<u8>,
}

/// Solves the challenge for an identity and signs the result with its key. Fails when no proof
/// is found within `max_pow_nonces` nonces.
///
/// # Errors
///
/// Returns [`Error::InvalidLength`] or [`Error::InvalidInput`] for invalid inputs or
/// parameters, [`Error::NoSolution`] if no proof is found within `max_pow_nonces`,
/// [`Error::SolverOverflow`] if an intermediate Equihash list overflows, or
/// [`Error::SigningFailed`] if signing fails.
#[allow(clippy::too_many_arguments)]
pub fn solve(
    super_node_id: &[u8],
    signer: &KeyPair,
    n: u32,
    k: u32,
    effort: u32,
    challenge_nonce: &[u8],
    max_pow_nonces: u64,
) -> Result<Proof> {
    let pubkey = signer.public_key().as_bytes();
    let seed = proof_of_work::seed(super_node_id, pubkey, challenge_nonce)?;
    let solution = proof_of_work::solve(&seed, n, k, effort, max_pow_nonces)?
        .ok_or(Error::NoSolution)?;
    let pow_nonce = proof_of_work::encode_nonce(solution.pow_nonce);
    let signature = sign(super_node_id, signer, challenge_nonce, &pow_nonce, effort)?;
    Ok(Proof {
        pow_nonce,
        solution: solution.indices,
        signature,
    })
}

/// Signs the registration message with a key that co-signs a solution already found (for example
/// the initial device key). The message binds the signer's own public key.
///
/// # Errors
///
/// Returns [`Error::SigningFailed`] if signing fails.
pub fn sign(
    super_node_id: &[u8],
    signer: &KeyPair,
    challenge_nonce: &[u8],
    pow_nonce: &[u8],
    effort: u32,
) -> Result<Vec<u8>> {
    let message = proof_of_work::signing_message(
        super_node_id,
        signer.public_key().as_bytes(),
        challenge_nonce,
        pow_nonce,
        effort,
    );
    signer.private_key().sign(&message).map(|sig| sig.to_vec())
}
