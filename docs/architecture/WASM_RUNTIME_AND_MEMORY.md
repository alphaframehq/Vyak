# Wasm Runtime, Host-Guest Separation & Memory Layout

## 1. Host-Guest Architecture

Vyak enforces a strict boundary between the **Rust compiler host** and the **WebAssembly deterministic guest**:

- **Host (Rust crates `vyak-lexer`, `vyak-parser`, `vyak-hir`, `vyak-mir`, `vyak-codegen-llvm`):**
  Performs lexing, parsing, static type-checking, Karaka ownership/borrow validation, `decl_idx` effect verification, WIT interface generation, and `wasm32-wasip1` emission. All compiler crates enforce `#![forbid(unsafe_code)]`.
- **Guest (`wasm32-wasip1` binary executed by `vyak_codegen_llvm::wasm_exec`):**
  Executes exclusively inside sandboxed linear Wasm memory (`PAGE_SIZE = 65536`, capped at `2048` pages = `128 MiB`, call depth cap `512`, step budget cap `500,000,000`). Host resources are exposed only via declared `wasi_snapshot_preview1` imports governed by sandbox capability rules.

---

## 2. Linear Memory Layout (`wasm32-wasip1`)

| Region | Address Range | Purpose |
|---|---|---|
| WASI Scratch & IOVECs | `0x0000 .. 0x0400` (`0 .. 1024`) | Scratch buffers for `fd_write`, `fd_read`, `path_open`, numeric formatting |
| Static Data Segment | `0x0400 .. data_end` | Interned immutable strings, PQC lookup constants (`Keccak` round constants, KDF/AEAD domain separators) |
| Heap Pointer Global (`global[0]`) | `max(align8(data_end), 4096)` upward | Monotonic `:adhikarana` bump-pointer region arena (`FN_ALLOC`) |

- **Allocation (`FN_ALLOC`):** 8-byte aligned bump-pointer allocation checking against `memory.size` and calling `memory.grow` on demand; traps cleanly on exhaustion.
- **Zeroization & Constant-Time Primitives:** Post-quantum helpers (`pqc_sha3_256`, `pqc_hmac_sha3_256`, `pqc_kdf`, `pqc_aead_seal/open`, `pqc_sign/verify`, `pqc_kem_*`, `pqc_ct_eq`) execute identically inside the Wasm Keccak sponge helpers (`wasm32_pqc.rs`, `wasm32_kem.rs`) with constant-time tag verification.

---

## 3. Sandbox, Capabilities, Fuel & Determinism Guarantees

- **Sandbox Policy (`WasmExecPolicy`):**
  - `max_steps`: Strict instruction fuel limit; infinite loops or runaway computation trap deterministically with `E_FUEL_EXCEEDED`.
  - `max_pages`: Validated **before** linear memory allocation so malicious `.wasm` headers claiming oversized initial memory trap cleanly instead of exhausting host memory.
  - Capability gates (`allow_io`, `allow_fs`, `allow_clock`, `allow_rng`): Unauthorized WASI `fd_write`, `path_open`/`fd_read`/`path_*`, `clock_time_get`, or `random_get` trap deterministically with `E_CAPABILITY_DENIED`.
- **Canonical ABI Component Linking:** Guest modules export `cabi_realloc` alongside `memory` and `_start`. External `.wasm` components execute in isolated `VmState` instances with separate linear memory and shared remaining fuel; unresolved non-WASI imports fail loudly with `E_WASM_UNRESOLVED_IMPORT`.
- **Numeric Parity:** Checked 64-bit integer arithmetic (`FN_I64_CHECKED_ADD`, `SUB`, `MUL`, `DIV`, `REM`) traps with exit code `101`; `-0.0` normalizes to `0.0` (`NaN`, `inf`, `-inf` via `FN_F64_TO_STR`); unsupported lowering fails with `E_WASM_UNSUPPORTED` (zero silent opcodes).
