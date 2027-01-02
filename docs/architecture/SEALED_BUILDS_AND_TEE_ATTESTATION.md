# `--sealed` Anti-Reversing Builds, Merkle Lockfiles & TEE Attestation

## 1. `--sealed` Release Mode (`vk build --sealed`, `vk pkg pack --sealed`)

- **Zero-Metadata Stripping (`VYKB` `VKB_FLAG_SEALED`):**
  - Plaintext human-readable identifiers in `"STRP"` and `"ASTI"` are replaced by deterministic domain-separated SHA3-256 opaque hashes (`"sym_<hex16>"`), span offsets/lengths are zeroed, `"WITM"` interface text is stripped, and custom Wasm debug sections are omitted.
  - Binary-search lookup in `"ASTI"` remains `O(log N)` using opaque IDs (`lookup_sealed_symbol`), preserving bit-for-bit reproducibility across hosts and directories.
- **Control-Flow Flattening Pass (`vyak-codegen-llvm`):**
  - Top-level basic blocks in `--sealed` Wasm functions are rewritten into a deterministic `br_table` state-machine dispatcher loop over opaque shuffled state indices derived via SHA3-256 of `(sutra_id, decl_idx)`, preventing straightforward CFG reconstruction while preserving bit-for-bit identical stdout and exit codes.

---

## 2. Merkle-Tree Transparency Lockfile (`vk.wasm.lock`)

- Every dependency in `[wasm_components]` produces a canonical SHA3-256 Merkle leaf over `(name, sha3_256, cache_rel, pubkey_sha3_256)` sorted by `name`.
- `vk.wasm.lock` stores `merkle_root`, ordered leaf digests, hybrid key fingerprints, and optional lockfile signature.
- `vk verify --locked`, `vk test --locked`, and `vk pkg verify` recompute and verify the full Merkle tree offline before executing any Wasm component (`E_LOCK_MERKLE_MISMATCH` on mismatch/poisoning).

---

## 3. Pluggable Hardware Enclave & Attestation (`vyak_runtime::attest`)

- **`AttestationProvider` trait:**
  - `measure_binary(&self, vkb_bytes: &[u8]) -> MeasurementDigest` (SHA3-256 digest of the packed artifact)
  - `generate_quote(&self, nonce: &[u8], measurement: &MeasurementDigest) -> Result<AttestationQuote, AttestationError>`
  - `verify_quote(&self, quote: &AttestationQuote, expected_measurement: &MeasurementDigest, expected_nonce: &[u8]) -> Result<(), AttestationError>`
- **`SimAttestationProvider`:** Deterministic local simulator always setting `AttestationMode::Simulated` and metadata marker `"SIMULATED_NON_PRODUCTION"`, enabling local verification of nonce freshness (`E_ATTEST_INVALID`), binary measurement binding (`E_ATTEST_INVALID`), and signature verification (`E_ATTEST_INVALID`) without enclave hardware.
