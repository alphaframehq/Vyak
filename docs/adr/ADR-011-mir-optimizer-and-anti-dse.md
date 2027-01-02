# ADR-011: Deterministic MIR Optimizer (`BTreeMap`/`BTreeSet`) and Anti-DSE Zeroization Barrier

## Status
Accepted (Phase C)

## Context
Running unoptimized bytecode or unoptimized native/Wasm IR in tight loops and helper-heavy contract programs adds significant call overhead and redundant runtime bounds/predicate checks. Simultaneously, cryptographic `@secret` handling must never be optimized away by Dead Store Elimination (DSE) or backend `-O3` passes, and `--opt-level` must maintain exact semantic parity (`stdout`, exit code, trap diagnostics) with `-O0`.

## Decision
1. **Ordered MIR Optimization (`vyak-mir/src/opt.rs`):**
   - Run verification (`contract`, `borrow`, `effect`, `secret`) **before** `optimize_mir(&mut mir, opt_level)` so semantic errors never depend on optimization level.
   - Restrict all compiler data structures inside `opt.rs` to `BTreeMap` and `BTreeSet` (avoiding `HashMap` randomized `RandomState` iteration order).
   - Restrict constant folding to checked non-overflowing arithmetic (`div/rem != 0`) so traps match `-O0` identically.
   - Only elide `MirStmt::Assert` when dominating proven facts or interval bounds prove the predicate unconditionally `true`.
2. **Backend Anti-DSE Barriers:**
   - Exempt `@secret` locals and `MirStmt::Assert` from MIR DCE/copy removal.
   - Emit opaque C-ABI volatile zeroization calls (`vyak_rt_zeroize_*`) in Cranelift and LLVM IR (`store volatile` + C-ABI call), alongside `memory.fill 0` in Wasm (`wasm32.rs`), preventing `-O3` / `opt_level = speed` from eliminating secret scrubbing.
3. **Pre-Decoded Fast Wasm Dispatch:**
   - Pool local frames and specialize hot i32/i64 instructions into direct variants in `wasm_exec.rs` with zero-alloc branch unwinding while enforcing identical `WasmExecPolicy` fuel and memory limits.

## Consequences
- Programs execute identically across `-O0`, `-O2`, `-O3`, `--release`, and `--sealed` across VM, Wasm, and Cranelift native binaries.
- `--release --sealed` `.vkb` artifacts remain bit-for-bit reproducible across different working directories.
- Cryptographic `@secret` cleanup and runtime contract traps survive aggressive backend optimization.
