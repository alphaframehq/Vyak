# Agent Guide (`AGENTS.md`)

This repository welcomes contributions from all developers and automated coding agents equally. Use this guide as the canonical operational contract when working inside the Vyak codebase.

## 1. Repository Invariants

1. **Memory Safety Boundary**: Every crate in `crates/` MUST retain `#![forbid(unsafe_code)]` **except** `crates/vyak-runtime`, where `unsafe` is strictly isolated to the bump arena allocator, host I/O, and runtime C-ABI exports with `#![deny(clippy::undocumented_unsafe_blocks)]` and explicit `// SAFETY:` comments.
2. **Toolchain**: Rust version is pinned in `rust-toolchain.toml` (`1.88.0`).
3. **Zero Placeholders**: Do not leave `todo!()`, `unimplemented!()`, or stub handlers in `crates/`.
4. **4-Backend Parity**: Language and builtin additions should behave identically across `vyak-vm` (VM), `vyak-codegen-cranelift` (native), `vyak-codegen-llvm` (`llvm-ir` and `wasm32-wasip1`), and pass differential comparison.
5. **Rule Traceability**: Changes touching normative language semantics must keep `[RULE-ID|PHASE]` references in `SPEC.md` and `python3 scripts/check_coverage.py --phase 7` passing (`COVERED`).
6. **Secret Hygiene**: Cryptographic helpers in `crates/vyak-span/src/pqc.rs` and `wasm32_kem.rs` must clear temporary secret buffers/polynomials via explicit zeroization before returning.

## 2. Using Vyak's Built-In Agent Interfaces

When authoring or verifying `.vk` code via the `vk` CLI or MCP server:

- **Inspect Language Schema**: `vk schema --json` (or MCP tool `vyak_schema`).
- **Simultaneous Check + Diff Run + Integrity**:
  ```bash
  vk verify <path-or-dir> --backend all --locked --json
  ```
  (or MCP tool `vyak_verify`).
- **Explain Any Diagnostic Code**:
  ```bash
  vk explain E_KR02 --json
  ```
- **Run Differential Test Suites**:
  ```bash
  vk test <tests-dir> --backend all --json
  ```
- **MCP Studio Integration**: Launch `vk mcp` over stdio (JSON-RPC 2.0 `initialize`, `tools/list`, `tools/call`).

## 3. Required Verification Before Completing Changes

Run the full gate pipeline locally inside `/workspace/asai`:

```bash
cargo fmt --all -- --check
cargo build -p vyak-runtime
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p vyak-tests --all-targets --features differential -- -D warnings
PROPTEST_CASES=2000 cargo test --workspace
cargo test -p vyak-tests --test diff_backends --features differential
python3 scripts/check_coverage.py --phase 7
```
