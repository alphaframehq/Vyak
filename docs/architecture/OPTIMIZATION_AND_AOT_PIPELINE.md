# Vyak Optimization & Native AOT Pipeline

## 1. Deterministic MIR Optimization Pipeline (`vyak-mir/src/opt.rs`)

Vyak separates compile-time semantic verification from optimization so `--opt-level 0|2|3` and `--release` can optimize aggressively with **zero test-to-production drift**:

1. **Pre-Optimization Verification (Always Run First):**
   - Refinement & Design-by-Contract purity (`E_REF02_IMPURE_PREDICATE`, `E_CON03_IMPURE_CONTRACT`)
   - Static constant-bound refinement checks (`E_REF01_REFINEMENT_VIOLATION`)
   - Dynamic contract/refinement `MirStmt::Assert` injection across entry, assignments, and all `phala` exits
   - 6-tag Karaka ownership & borrow checker (`E_KR01`..`E_KR08`)
   - `@pure` / `@cap(...)` `decl_idx` effect isolation (`E_EF01`..`E_EF03`)
   - `@secret` constant-time branch/index/leak verifier (`E_SEC01`..`E_SEC03`)

2. **Optimization Passes (`OptLevel::O0`, `O2`, `O3`):**
   - Uses ordered `BTreeMap` / `BTreeSet` containers exclusively so MIR, native object code, LLVM IR, and Wasm bytecode are 100% deterministic and reproducible across working directories.
   - **Constant Folding & Algebraic Simplification:** Overflow-checked integer/float/boolean folding (`checked_add`/`sub`/`mul`/`div`/`rem`) preserving runtime division-by-zero and overflow panics; constant `yadi` branch pruning.
   - **Copy Propagation & Dead Code Elimination (DCE):** Eliminates unreachable blocks after `phala`, unused pure bindings, and local copies while keeping all calls, side-effecting statements, `MirStmt::Assert` guards, and `@secret` locals intact.
   - **Cost-Bounded `@pure` Inlining (`O2`/`O3`):** Hygienically inlines small non-recursive `@pure` leaf functions (remapping parameters and locals) to eliminate call overhead in tight loops and expose dominated contract facts.
   - **Interval & Dominating-Fact Guard Elision (`O2`/`O3`):** Tracks integer interval bounds (`[min, max]`) and dominating proven predicates across straight-line statements, eliding only statically proven redundant `MirStmt::Assert` checks (never eliding unproven or mutated guards).
   - **Post-Optimization Validation:** Rebuilds canonical basic-block Karaka DAGs (`build_block_dag`) and re-runs bounded escape analysis (`analyze_escapes`).

---

## 2. Anti-DSE Security & High-Speed Backends

- **Cranelift AOT (`vyak-codegen-cranelift`):** Uses `opt_level = speed` when compiling under `--opt-level 2|3` or `--release`. Links against `libvyak_rt.a` (`vyak-runtime`).
- **LLVM IR (`vyak-codegen-llvm`):** Emits function attributes (`nounwind`, `alwaysinline` hints for tiny `@pure` helpers where appropriate) under `--opt-level 2|3` and `--release`. If `clang` or `llc` is available on `PATH`, `vk build --backend llvm` lowers `.ll` at `-O3` to a native binary; otherwise emits optimized `.ll` via `--emit llvm-ir` or fails loudly with `E_LLVM_TOOLCHAIN_MISSING`.
- **WebAssembly (`wasm32-wasip1`) + Fast `wasm_exec.rs`:** Elides statically proven in-bounds constant array checks (`0 <= idx < len`) at Wasm emission time and uses a flat pre-decoded opcode set with local frame slot pooling (`no heap alloc per call`) and zero-alloc branch stack unwinding in `wasm_exec.rs` while keeping `WasmExecPolicy` step metering, memory bounds, and capability checks exact.
- **Anti-DSE Zeroization Barrier:**
  - `vyak-runtime` exports C-ABI `vyak_rt_zeroize_buf`, `vyak_rt_zeroize_str`, `vyak_rt_zeroize_words`, and `vyak_rt_zeroize_scalar` implemented with `core::ptr::write_volatile` and `core::sync::atomic::compiler_fence(Ordering::SeqCst)`.
  - Cranelift emits opaque runtime zeroization calls, LLVM IR emits `store volatile` + `@vyak_rt_zeroize_*`, and Wasm emits `memory.fill 0` + local clearing before every function return—guaranteeing `-O3`, `--release`, and `--sealed` builds never strip `@secret` cleanup.
