# `core/crypto/src/pow/`

The `pow` module implements Boson's registration proof of work, mirroring `io.bosonnetwork.crypto.pow` in `Boson.Java`:

| Module | Java Reference | Purpose |
| --- | --- | --- |
| `pow::equihash` | `Equihash` | Memory-hard Wagner Equihash solver and verifier. |
| `pow::proof_of_work` | `ProofOfWork` | Puzzle seed, effort hash, and registration signing message. |
| `pow::registration` | `RegistrationPowClient` | Client-side challenge solving and identity co-signing. |

## Wire Compatibility

Leaf hashing (`Blake2b` with `"BosonPoW" || n_le32 || k_le32` personalization), canonical subtree ordering, deterministic solution ordering, effort hashing (`Blake2b-256`), and registration signing messages are byte-for-byte compatible with `Boson.Java`.

## Intentional Safety Differences from `Boson.Java`

To harden the Rust implementation against resource exhaustion and malformed untrusted inputs:

- **Solver initial list guard (`equihash::solve`):** While `equihash::collision_bits` accepts `L <= 30` (matching Java), `equihash::solve` returns `Error::InvalidParameter` immediately if `2^(L + 1) > MAX_LIST_SIZE` (`2^22`, i.e. `L >= 22`), preventing runaway allocations that Java does not cap upfront.
- **Solver intermediate list overflow (`equihash::solve`):** If an intermediate Wagner round exceeds `MAX_LIST_SIZE` entries, `equihash::solve` aborts with `Error::SolverOverflow` (whereas Java throws `IllegalStateException` or exhausts heap memory).
- **Bounded verifier memory & fail-closed validation (`equihash::verify`):** Rather than allocating Java's `boolean[1 << (L + 1)]` (which overflows to a negative array size or allocates 2 GiB at `L = 30`), Rust validates canonical ordering first and checks duplicate indices in a fixed stack buffer (`k <= 8`) or a `HashSet` sized to `2^k` (`k > 8`). Invalid `(n, k)` parameters return `false` instead of throwing `IllegalArgumentException`.
- **Early effort check (`proof_of_work::verify`):** After checking seed/parameter/length validity, `proof_of_work::verify` checks the single Blake2b-256 effort hash before computing the `2^k` Equihash leaf hashes.
