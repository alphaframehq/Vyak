# Security Policy (`v1.0.0-rc1`)

## Architectural Safety & Cryptographic Boundaries

- **Memory-Safe Compiler & Cryptography (`#![forbid(unsafe_code)]`)**: All crates except `crates/vyak-runtime` enforce `#![forbid(unsafe_code)]`. All FIPS 202 (`SHA3-256`, `SHA3-512`, `SHAKE256`), RFC 2104 `HMAC-SHA3-256`, RFC 8032 KAT-verified `Ed25519`, FIPS 205 `SLH-DSA-SHAKE-128f` signatures, `ML-KEM-512` (with Fujisaki-Okamoto implicit rejection), `pqc_kdf`, Encrypt-then-MAC AEAD (`pqc_aead_*`), constant-time equality (`ct_eq`), canonical JSON parsing (`MAX_JSON_DEPTH = 64`), and `wasm32-wasip1` validation/execution are implemented in pure safe Rust.
- **Controlled Runtime FFI (`crates/vyak-runtime`)**: `crates/vyak-runtime` enforces `#![deny(clippy::undocumented_unsafe_blocks)]`; all `unsafe` blocks are isolated to the `:adhikarana` bump arena allocator, host I/O/net/concurrency bindings, and C-ABI runtime exports with explicit `// SAFETY:` proofs and null-pointer guards.
- **Static Secret Isolation (`@secret`) & Anti-DSE Zeroization**:
  - `vyak-mir` performs fixed-point taint tracking across variable rebinds, `gana` structs, collections (`Vec`, `Map`, `Set`), `chakra` loop back-edges, closures, channels, contracts/refinements, and `:karta` parameter write-backs.
  - Rejects secret-dependent branches/assertions (`E_SEC01_SECRET_BRANCH`), secret indices (`E_SEC02_SECRET_INDEX`), and leaks (`E_SEC03_SECRET_LEAK`).
  - Scrubs sensitive runtime buffers (`zeroize_bytes`, `zeroize_poly`, native/LLVM volatile barriers, Wasm bulk-memory `memory.fill`) surviving `-O3` Dead-Store Elimination.
- **Sealed Supply-Chain Packaging & Replay Integrity**:
  - `VYKB` v1 supports `--release --sealed` control-flow flattening, stripped symbol metadata, hashed `ASTI` lookup, constant-time SHA3-256 integrity verification, and hybrid `Ed25519 + SLH-DSA-SHAKE-128f` signatures (`vk pkg verify --pubkey`).
  - `VKTR` v1 replay traces bind binary SHA3-256 digests (`E_REPLAY01_BINARY_MISMATCH`), enforce constant-time integrity (`E_REPLAY02_TRACE_CORRUPT`), and redact `@secret` payloads (`***REDACTED_SECRET***`) before disk emission.
- **Deterministic Sandbox Limits**: Wasm execution enforces capability permissions (`--deny-cap`), bounded linear memory (`max_pages = 2048` including `memory.grow`), and deterministic execution fuel (`--max-steps`). Strict hardware TEE attestation (`--strict-hardware`) rejects all software-simulated or non-hardware-rooted quotes (`E_ATTEST_INVALID`).

## Open Security Challenge & Vulnerability Disclosure

We invite developers, security researchers, and automated auditing agents to test Vyak's guarantees against our public Open Security Challenge kit:

- [security-challenge/THREAT_MODEL.md](security-challenge/THREAT_MODEL.md)
- [security-challenge/CHALLENGE_RULES.md](security-challenge/CHALLENGE_RULES.md)
- Verification harness: `python3 security-challenge/verify_challenges.py`

If you discover a valid bypass, soundness bug, panic on hostile input, backend drift, or cryptographic flaw:

1. **Do not** disclose zero-day exploits publicly in an issue before maintainers have investigated.
2. Open a private GitHub Security Advisory (or contact the repository maintainers directly) with:
   - Exact git commit hash and reproducible `--locked` steps using `./target/release/vk`.
   - Minimal `.vk`, `.wasm`, `.vkb`, or `.vktr` reproducer and observed vs expected diagnostic/output.
   - Affected backend (`vm`, `native`, `llvm-ir`, or `wasm32-wasip1`).
