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

//! A self-contained Equihash puzzle: finding a solution is memory-hard, verifying one is cheap.
//!
//! The leaf string for index `i` is the high `n` bits of
//! `Blake2b(personal = "BosonPoW" || n_le32 || k_le32, message = input || i_be32)`. A solution is
//! `2^k` distinct indices forming a tree whose leaves XOR to zero, each depth-`d` subtree zeroing
//! its leading `d * L` bits (`L = n / (k + 1)`), and the left subtree's first index below the
//! right's.
//!
//! # Intentional Differences from `Boson.Java` (`Equihash`)
//!
//! Solutions and deterministic solution ordering are byte-for-byte compatible with the Java SDK,
//! while error handling and resource guards are hardened for untrusted inputs:
//!
//! - **Bounded solver memory (`MAX_LIST_SIZE = 2^22`):** While `collision_bits` accepts `L <= 30`
//!   (matching Java), [`solve`] rejects parameters whose initial list `2^(L + 1)` exceeds
//!   `MAX_LIST_SIZE` with [`Error::InvalidInput`] (for `L >= 22`, where Java would attempt an
//!   unbounded allocation), and aborts with [`Error::SolverOverflow`] if an intermediate Wagner
//!   round overflows `MAX_LIST_SIZE` (where Java throws `IllegalStateException` or runs out of
//!   memory).
//! - **Bounded verifier memory and fail-closed validation:** [`verify`] returns `false` on invalid
//!   `(n, k)` (where Java throws `IllegalArgumentException`) and checks duplicate indices with a
//!   fixed stack buffer (`k <= 8`) or a `HashSet` (`k > 8`) sized to `2^k` rather than Java's
//!   `boolean[1 << (L + 1)]`, preventing 2 GiB allocations or `NegativeArraySizeException` at
//!   large `L` (for example `L = 30`).

use std::collections::HashSet;

use blake2b_simd::{Params, State};

use crate::{Error, Result};

const PERSONAL_PREFIX: &[u8; 8] = b"BosonPoW";
const MAX_HASH_BYTES: usize = 64; // n <= 512 => ceil(n / 8) <= 64

// Guard against pathological memory growth during solving. Well-chosen parameters keep the
// intermediate list near its initial size; this cap only trips on misuse.
const MAX_LIST_SIZE: usize = 1 << 22;

// Upper bound for stack-sorted duplicate detection during verification (k <= 8).
const STACK_VERIFY_LIMIT: usize = 256;

/// Validates the parameters and returns the collision bit length `L = n / (k + 1)`.
///
/// # Errors
///
/// Returns [`Error::InvalidInput`] if `k`, `n`, or `L` is out of range or `n` is not divisible
/// by `k + 1`.
pub fn collision_bits(n: u32, k: u32) -> Result<u32> {
    if !(1..=20).contains(&k) {
        return Err(Error::InvalidInput("Equihash k must be in 1..=20"));
    }
    if !(2..=512).contains(&n) {
        return Err(Error::InvalidInput("Equihash n must be in 2..=512"));
    }
    if !n.is_multiple_of(k + 1) {
        return Err(Error::InvalidInput(
            "Equihash n must be divisible by (k + 1)",
        ));
    }
    let l = n / (k + 1);
    if !(1..=30).contains(&l) {
        return Err(Error::InvalidInput(
            "Equihash collision length must be in 1..=30",
        ));
    }
    Ok(l)
}

/// The number of leaf indices in a solution: `2^k`.
///
/// # Panics
///
/// Panics if `k >= usize::BITS`.
#[must_use]
pub const fn solution_length(k: u32) -> usize {
    1usize
        .checked_shl(k)
        .expect("Equihash k exceeds usize bit width")
}

fn leaf_base_state(input: &[u8], n: u32, k: u32) -> State {
    let hash_bytes = n.div_ceil(8) as usize;
    let mut personalization = [0u8; 16];
    personalization[..8].copy_from_slice(PERSONAL_PREFIX);
    personalization[8..12].copy_from_slice(&n.to_le_bytes());
    personalization[12..].copy_from_slice(&k.to_le_bytes());
    let mut state = Params::new()
        .hash_length(hash_bytes)
        .personal(&personalization)
        .to_state();
    state.update(input);
    state
}

fn leaf_from_state(base: &State, index: u32, n: u32, hash_bytes: usize) -> [u8; MAX_HASH_BYTES] {
    let mut state = base.clone();
    state.update(&index.to_be_bytes());
    let digest = state.finalize();
    let mut output = [0u8; MAX_HASH_BYTES];
    output[..hash_bytes].copy_from_slice(digest.as_bytes());
    if !n.is_multiple_of(8) {
        output[hash_bytes - 1] &= 0xff << (8 - n % 8);
    }
    output
}

/// The `n`-bit leaf string for one index: `ceil(n / 8)` bytes, the low bits past `n` zeroed.
///
/// # Panics
///
/// Panics if `n` is outside `1..=512`.
#[must_use]
pub fn leaf(input: &[u8], index: u32, n: u32, k: u32) -> Vec<u8> {
    assert!(
        (1..=512).contains(&n),
        "Equihash n must be in 1..=512, got {n}"
    );
    let hash_bytes = n.div_ceil(8) as usize;
    let base = leaf_base_state(input, n, k);
    leaf_from_state(&base, index, n, hash_bytes)[..hash_bytes].to_vec()
}

/// Verifies a solution: `2^k` indices in solution order. Invalid parameters verify nothing
/// (fail-closed `false`, avoiding large allocations at high `L`).
#[must_use]
pub fn verify(input: &[u8], n: u32, k: u32, indices: &[u32]) -> bool {
    let Ok(l) = collision_bits(n, k) else {
        return false;
    };
    let count = solution_length(k);
    if indices.len() != count || !has_canonical_ordering(indices) {
        return false;
    }
    let index_bound = 1u32 << (l + 1);
    if count <= STACK_VERIFY_LIMIT {
        let mut sorted = [0u32; STACK_VERIFY_LIMIT];
        let buf = &mut sorted[..count];
        for (dst, &index) in buf.iter_mut().zip(indices) {
            if index >= index_bound {
                return false;
            }
            *dst = index;
        }
        buf.sort_unstable();
        if buf.windows(2).any(|pair| pair[0] == pair[1]) {
            return false;
        }
    } else {
        let mut seen = HashSet::with_capacity(count);
        for &index in indices {
            if index >= index_bound || !seen.insert(index) {
                return false; // out of range or duplicate
            }
        }
    }
    let hash_bytes = n.div_ceil(8) as usize;
    let base = leaf_base_state(input, n, k);
    verify_node(&base, n, hash_bytes, l, indices)
        .is_some_and(|root| is_all_zero(&root[..hash_bytes]))
}

// Checks the canonical subtree ordering condition without hashing or heap allocation.
fn has_canonical_ordering(indices: &[u32]) -> bool {
    let width = indices.len();
    if width <= 1 {
        return true;
    }
    let mid = width / 2;
    indices[0] < indices[mid]
        && has_canonical_ordering(&indices[..mid])
        && has_canonical_ordering(&indices[mid..])
}

// Verifies a subtree of indices and returns its XOR string, or None if the collision
// conditions fail.
fn verify_node(
    base: &State,
    n: u32,
    hash_bytes: usize,
    l: u32,
    indices: &[u32],
) -> Option<[u8; MAX_HASH_BYTES]> {
    let width = indices.len();
    if width == 1 {
        return Some(leaf_from_state(base, indices[0], n, hash_bytes));
    }
    let mid = width / 2;
    let left = verify_node(base, n, hash_bytes, l, &indices[..mid])?;
    let right = verify_node(base, n, hash_bytes, l, &indices[mid..])?;
    let x = xor_inline(&left, &right, hash_bytes);
    // A subtree covering 2^d leaves must have its leading d * L bits zeroed.
    let zeroed = width.trailing_zeros() * l;
    if zeroed < n && !has_leading_zero_bits(&x[..hash_bytes], zeroed) {
        return None;
    }
    Some(x)
}

/// Finds solutions with Wagner's algorithm: zero, one or several, each in canonical order and
/// passing [`verify`]. Finds the same solutions, in the same order, as the Java SDK.
///
/// # Errors
///
/// Returns [`Error::InvalidInput`] if `(n, k)` is invalid or the initial list `2^(L + 1)`
/// exceeds `MAX_LIST_SIZE` (`2^22`), or [`Error::SolverOverflow`] if an intermediate Wagner round
/// overflows `MAX_LIST_SIZE`.
pub fn solve(input: &[u8], n: u32, k: u32) -> Result<Vec<Vec<u32>>> {
    let l = collision_bits(n, k)?;
    let list_size = 1usize
        .checked_shl(l + 1)
        .filter(|size| *size <= MAX_LIST_SIZE)
        .ok_or(Error::InvalidInput(
            "Equihash initial list exceeds solver memory limit",
        ))?;
    let hash_bytes = n.div_ceil(8) as usize;
    let num_buckets = 1usize << l;
    let base = leaf_base_state(input, n, k);

    // Flat pools avoid per-entry heap allocations and keep each entry packed to `hash_bytes`.
    let mut bits_pool = Vec::with_capacity(list_size * hash_bytes);
    for index in 0..list_size as u32 {
        let leaf = leaf_from_state(&base, index, n, hash_bytes);
        bits_pool.extend_from_slice(&leaf[..hash_bytes]);
    }
    let mut indices_pool: Vec<u32> = (0..list_size as u32).collect();
    let mut solutions = Vec::new();

    // Reusable buffers for O(N) stable counting sort across rounds, preserving Java's exact
    // collision and solution order.
    let mut keys = Vec::with_capacity(list_size);
    let mut order = Vec::with_capacity(list_size);
    let mut offsets = vec![0u32; num_buckets + 1];
    let mut write_pos = vec![0u32; num_buckets];

    for round in 1..=k {
        let width = 1usize << (round - 1);
        let num_entries = indices_pool.len() / width;
        if num_entries < 2 {
            break;
        }
        let start_bit = (round - 1) * l;

        keys.clear();
        offsets.fill(0);
        for entry_idx in 0..num_entries {
            let bits = &bits_pool[entry_idx * hash_bytes..(entry_idx + 1) * hash_bytes];
            let key = extract_bits(bits, start_bit, l);
            keys.push(key);
            offsets[key as usize + 1] += 1;
        }
        for bucket in 1..=num_buckets {
            offsets[bucket] += offsets[bucket - 1];
        }
        write_pos.copy_from_slice(&offsets[..num_buckets]);
        order.resize(num_entries, 0);
        for (entry_idx, &key) in keys.iter().enumerate() {
            let pos = &mut write_pos[key as usize];
            order[*pos as usize] = entry_idx as u32;
            *pos += 1;
        }

        if round == k {
            for bucket in 0..num_buckets {
                let group = &order[offsets[bucket] as usize..offsets[bucket + 1] as usize];
                if group.len() < 2 {
                    continue;
                }
                for i in 0..group.len() {
                    let left = group[i] as usize;
                    let l_bits = &bits_pool[left * hash_bytes..(left + 1) * hash_bytes];
                    for &right_u32 in &group[i + 1..] {
                        let right = right_u32 as usize;
                        let r_bits = &bits_pool[right * hash_bytes..(right + 1) * hash_bytes];
                        // On the final round, XOR is all-zero iff both bit strings are equal.
                        // Checking equality first rejects nearly all pairs before disjoint()
                        // or heap-allocating the merged solution.
                        if l_bits != r_bits {
                            continue;
                        }
                        let l_idx = &indices_pool[left * width..(left + 1) * width];
                        let r_idx = &indices_pool[right * width..(right + 1) * width];
                        if !disjoint(l_idx, r_idx) {
                            continue;
                        }
                        solutions.push(merge_canonical(l_idx, r_idx));
                    }
                }
            }
        } else {
            let next_width = width * 2;
            let mut next_bits = Vec::with_capacity(list_size * hash_bytes);
            let next_indices_cap = list_size
                .checked_mul(next_width)
                .filter(|&cap| cap <= MAX_LIST_SIZE)
                .unwrap_or(0);
            let mut next_indices = Vec::with_capacity(next_indices_cap);
            let mut next_count = 0usize;

            for bucket in 0..num_buckets {
                let group = &order[offsets[bucket] as usize..offsets[bucket + 1] as usize];
                if group.len() < 2 {
                    continue;
                }
                for i in 0..group.len() {
                    let left = group[i] as usize;
                    let l_bits = &bits_pool[left * hash_bytes..(left + 1) * hash_bytes];
                    let l_idx = &indices_pool[left * width..(left + 1) * width];
                    for &right_u32 in &group[i + 1..] {
                        let right = right_u32 as usize;
                        let r_idx = &indices_pool[right * width..(right + 1) * width];
                        if !disjoint(l_idx, r_idx) {
                            continue;
                        }
                        next_count += 1;
                        if next_count > MAX_LIST_SIZE {
                            return Err(Error::SolverOverflow);
                        }
                        let r_bits = &bits_pool[right * hash_bytes..(right + 1) * hash_bytes];
                        for byte_idx in 0..hash_bytes {
                            next_bits.push(l_bits[byte_idx] ^ r_bits[byte_idx]);
                        }
                        if l_idx[0] < r_idx[0] {
                            next_indices.extend_from_slice(l_idx);
                            next_indices.extend_from_slice(r_idx);
                        } else {
                            next_indices.extend_from_slice(r_idx);
                            next_indices.extend_from_slice(l_idx);
                        }
                    }
                }
            }
            bits_pool = next_bits;
            indices_pool = next_indices;
        }
    }
    Ok(solutions)
}

/// Encodes a solution as big-endian 32-bit indices, the form the effort hash and the
/// registration request use.
#[must_use]
pub fn encode_solution(indices: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(indices.len() * 4);
    for index in indices {
        out.extend_from_slice(&index.to_be_bytes());
    }
    out
}

/// Decodes a solution encoded by [`encode_solution`].
///
/// # Errors
///
/// Returns [`Error::InvalidEncoding`] if `bytes.len()` is not a multiple of 4.
pub fn decode_solution(bytes: &[u8]) -> Result<Vec<u32>> {
    if !bytes.len().is_multiple_of(4) {
        return Err(Error::InvalidEncoding(
            "Equihash solution byte length must be a multiple of 4",
        ));
    }
    Ok(bytes
        .as_chunks::<4>()
        .0
        .iter()
        .copied()
        .map(u32::from_be_bytes)
        .collect())
}

// Extracts length bits (1 <= length <= 30) starting at start_bit, bit 0 being the MSB of byte 0.
fn extract_bits(bytes: &[u8], start_bit: u32, length: u32) -> u32 {
    let byte_offset = (start_bit / 8) as usize;
    let bit_offset = start_bit % 8;
    let bytes_to_read = (bit_offset + length).div_ceil(8) as usize;
    let mut acc = 0u64;
    for &b in &bytes[byte_offset..byte_offset + bytes_to_read] {
        acc = (acc << 8) | u64::from(b);
    }
    let total_bits = (bytes_to_read as u32) * 8;
    let shift = total_bits - bit_offset - length;
    let mask = (1u64 << length) - 1;
    ((acc >> shift) & mask) as u32
}

// Whether the first count bits (from the MSB) are all zero.
fn has_leading_zero_bits(bytes: &[u8], count: u32) -> bool {
    let full_bytes = (count / 8) as usize;
    if bytes[..full_bytes].iter().any(|&b| b != 0) {
        return false;
    }
    let rem = count % 8;
    rem == 0 || bytes[full_bytes] & (0xff << (8 - rem)) == 0
}

fn is_all_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == 0)
}

fn xor_inline(
    left: &[u8; MAX_HASH_BYTES],
    right: &[u8; MAX_HASH_BYTES],
    len: usize,
) -> [u8; MAX_HASH_BYTES] {
    let mut out = [0u8; MAX_HASH_BYTES];
    for i in 0..len {
        out[i] = left[i] ^ right[i];
    }
    out
}

fn disjoint(left: &[u32], right: &[u32]) -> bool {
    !left.iter().any(|index| right.contains(index))
}

// Concatenates the two index lists so the one with the smaller first index comes first.
fn merge_canonical(left: &[u32], right: &[u32]) -> Vec<u32> {
    let (first, second) = if left[0] < right[0] {
        (left, right)
    } else {
        (right, left)
    };
    let mut out = Vec::with_capacity(first.len() + second.len());
    out.extend_from_slice(first);
    out.extend_from_slice(second);
    out
}
