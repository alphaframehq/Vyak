# Post-Quantum Hybrid Cryptography & `@secret` Constant-Time Model

## 1. Hybrid Post-Quantum Artifact Signatures (`vyak_span::pqc`, `vyak_span::vkb`)

Vyak provides FIPS 202 **SHA3-256**, **SHA3-512**, **SHAKE256**, **ML-KEM-512**, pure-Rust **Ed25519 (Edwards25519)**, and stateless NIST **FIPS 205 SLH-DSA-SHAKE-128f** (stateless 22-layer XMSS hypertree + WOTS+ + FORS over SHAKE256) hybrid signatures over domain-separated **SHA3-512** digests:

- **Stateless Multi-Message Safety (FIPS 205 SLH-DSA):** Standalone FORS is few-time and unsafe for repeated package signing under one keypair; therefore `hybrid_keygen`, `hybrid_sign`, and `hybrid_verify` bind each message via `PRF_msg` + `H_msg` into a 66-bit `(idx_tree, idx_leaf)` path across $2^{66}$ single-use hypertree instances, guaranteeing safe unlimited `.vkb` artifact and TEE quote signing under a single key.
- **Hybrid Signing Key (`vk keygen --pq`):** Generates both an **Ed25519** signing keypair and a **FIPS 205 SLH-DSA-SHAKE-128f** keypair (`"scheme": "Ed25519+SLH-DSA-SHAKE-128f"`, `"pk_ed25519"`, `"pk_slh_dsa"`, `"sk_ed25519"`, `"sk_slh_dsa"`).
- **Hybrid Verification (`vk pkg verify --pubkey`):** Hashes the canonical `VYKB` artifact body using domain-separated `SHA3-512("VYAK-HYBRID-SIG-v1\0" || digest)` and verifies **both** the Ed25519 equation `[S]B == R + [k]A` and the FIPS 205 SLH-DSA hypertree signature in constant time. Any 1-bit tamper in header, payload, signature, or footer fails with `E_VKB_SIG_INVALID` or `E_VKB_CORRUPT`.
- **Network-Gated ML-KEM (`@cap(net)`):** `std/pqc` exports `@cap(net)` ML-KEM-512 key-encapsulation wrappers (`net_kem_pair`, `net_kem_encaps`, `net_kem_decaps`), enforced statically by `vyak_mir::effect`. Calling them without `@cap(net)` in capability-checked contexts fails with `E_EF03_CAPABILITY_MISSING` / `E_EF01_PURE_EFFECT_VIOLATION`.

---

## 2. `@secret` Qualifier & Constant-Time Compiler Enforcement (`vyak-parser`, `vyak-hir`, `vyak-mir`)

- **Syntax:** Variables, parameters, and return types accept `@secret` (`let @secret k: i64 = ...;`, `let k: @secret str = ...;`, `sutra f(@secret key:karana: str) -> @secret str`).
- **Taint Propagation & Static Diagnostics (`vyak_mir::secret`):**
  1. **No Secret Control Flow (`E_SEC01_SECRET_BRANCH`):** Conditional guards in `yadi`, `chakra`, `match` scrutinees, and contract assertions must not depend on raw `@secret` values.
  2. **No Secret Indexing (`E_SEC02_SECRET_INDEX`):** Array `[T; N]` and `Vec<T>` indices must not depend on `@secret` values.
  3. **No Secret I/O Leaks (`E_SEC03_SECRET_LEAK`):** Printing, filesystem writes, JSON serialization, or unencrypted output calls on `@secret` values are rejected at compile time.
- **Deterministic Wasm Memory Zeroization (`vyak-codegen-llvm`):**
  - `@secret` stack/linear-memory buffers (`str`, `bytes`, `gana`, `[T; N]`, `Vec<T>`) emit Wasm bulk-memory `memory.fill` (`0xfc 0x0b 0x00`) with byte `0x00`, and scalar `@secret` Wasm locals are overwritten with `0` before scope/return exit or trap (while preserving returned heap buffers).
