# ADR-009: Hybrid Post-Quantum Signatures, `@secret` Isolation, `--sealed` Builds & Pluggable TEE

- **Status:** Accepted
- **Context:** Hardening Vyak against harvest-now-decrypt-later attacks, timing side-channels, binary reverse engineering, dependency substitution, and untrusted host execution without adding external network or C/Rust dependency lock-in.
- **Decision:**
  1. Implement deterministic pure-Rust Edwards25519 + NIST FIPS 205 `SLH-DSA-SHAKE-128f` stateless PQ hybrid signatures over domain-separated FIPS 202 SHA3-512 inside `vyak_span::pqc`, plus `"SIGP"` signature trailers inside `VYKB`.
  2. Enforce `@secret` taint tracking (`E_SEC01_SECRET_BRANCH`, `E_SEC02_SECRET_INDEX`, `E_SEC03_SECRET_LEAK`) in `vyak_mir::secret` alongside Wasm `memory.fill` zeroization (`0xfc 0x0b 0x00`) on scope exit.
  3. Add `--sealed` mode stripping readable symbols to opaque SHA3 hashes in `"STRP"`/`"ASTI"` and flattening Wasm multi-node function bodies into deterministic `br_table` dispatch loops.
  4. Upgrade `vk.wasm.lock` to full SHA3-256 Merkle root transparency (`E_LOCK_MERKLE_MISMATCH`) and define `AttestationProvider` + `SimAttestationProvider` in `vyak_runtime::attest`.
- **Consequences:** All cryptographic, constant-time, anti-reversing, supply-chain Merkle, and enclave attestation invariants execute offline with `#![forbid(unsafe_code)]` (outside `vyak-runtime`'s C-ABI arena) and bit-for-bit parity.
