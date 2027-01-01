# Vyak Compiler Phase Contracts (`GR` -> `TY` -> `KR` -> `DG` -> `RT`)

This document is the normative contract for each compiler phase in the Vyak toolchain (`crates/vyak-*`). Every phase enforces **Zero Test-to-Production Drift**: errors fail loudly with stable diagnostic codes, and identical inputs produce bit-for-bit deterministic intermediate representations and WebAssembly binaries.

---

## 1. Phase GR — Lexing, Parsing & Formatting (`vyak-lexer`, `vyak-parser`)

- **Rules:** `[GR-01|P1]`..`[GR-05|P1]`
- **Inputs:** UTF-8 source files resolved through `SourceMap`.
- **Outputs:** Canonical `Program` AST with explicit source `Span`s and canonical pretty-printed source via `vyak_parser::fmt::format_program`.
- **Attributes & Annotations:**
  - Dispatch attributes on `sutra`: `apavada`, `pratishedha(const_expr)`, `@priority(N)`.
  - Effect/capability isolation attributes on `sutra`: `@pure`, `@cap(io, fs, net, clock, rng, state)`.
- **Invariants:**
  - **Roundtrip Idempotence:** `format_program(parse(src)) == format_program(parse(format_program(parse(src))))`.
  - **Fuzz Safety:** Arbitrary byte/UTF-8 token streams never trigger panics or slice bounds faults.

---

## 2. Phase TY — Static Typing & Paribhasha Dispatch (`vyak-hir`)

- **Rules:** `[TY-01|P2]`..`[TY-04|P2]`
- **Contracts:**
  - Strictly typed numeric and aggregate checking (`E_TY01_*` on mismatch; explicit `as` casts only).
  - `@anuvritti` lexical context binding (`E_TY02_ANUVRITTI`).
  - `pratyahara` bitmask subtyping (`u64` inline up to 64 variants, deterministic `[u64; N]` spill above 64).
  - Total-order `sutra` dispatch: `pratishedha` -> `apavada` specificity -> `@priority(N)` -> lexical order (`E_TY04_AMBIGUOUS_DISPATCH` on exact tie).
  - Capability validation: `@pure` lowers to `Some(vec![])`, `@cap(...)` validates against `{"io", "fs", "net", "clock", "rng", "state"}` (`E_EF02_UNKNOWN_CAPABILITY` on unknown capability). Unannotated `sutra` carries `None` (ambient).

---

## 3. Phase DG — Order-Independent Karaka DAG & Effect Barrier (`vyak-mir`)

- **Rules:** `[DG-01|P3a]`..`[DG-04|P3a]`
- **Contracts:**
  - Every statement in a basic block receives a monotonic `decl_idx` (`0, 1, 2...`).
  - Data dependency edges derive from Vibhakti roles (`:karta` write barrier, `:karma`/`:sampradana` consume, `:karana`/`:apadana` read). Dependency cycles fail with `E_DG01_CYCLE`.
  - Effectful operations serialize strictly in ascending `decl_idx` order.
  - **Compile-Time Effect Isolation (`vyak_mir::effect`):**
    - Transitive call-graph fixed-point inference tracks `EffectSet` (`Io`, `Fs`, `Net`, `Clock`, `Rng`, `State`) per `sutra`.
    - Any statement (`decl_idx`) or callee introducing an undeclared effect inside `@pure` fails with `E_EF01_PURE_EFFECT_VIOLATION`.
    - Any statement (`decl_idx`) or callee requiring a capability omitted from `@cap(...)` fails with `E_EF03_CAPABILITY_MISSING`.

---

## 4. Phase KR — Six-Tag Karaka Flow-Sensitive Borrow Checking (`vyak-mir`)

- **Rules:** `[KR-01|P3b]`..`[KR-08|P3b]`
- **Contracts:** Runs on the canonical topological DAG order rather than raw source order:
  - `:karta` exclusive mutable access conflict check (`E_KR01_KARTA_CONFLICT`).
  - `:karma` / `:sampradana` consuming move on non-`Copy` types (`str`, `bytes`, `Vec<T>`, `gana`, `pratyahara`, `[T; N]`, closures) (`E_KR02_USE_AFTER_MOVE`).
  - `:karana` shared immutable borrow and `:apadana` sub-view lock (`E_KR05_BORROWED_MOVE`).
  - Zero-lifetime return rule (`E_KR06_RETURN_BORROW`).
  - Conditional `MaybeMoved` (`E_KR07_MAYBE_MOVED`) and loop-move restriction (`E_KR08_MOVE_IN_LOOP`).

---

## 5. Phase RT — Bounded Escape Analysis & Deterministic Execution (`vyak-mir`, `vyak-codegen-llvm`, `vyak-vm`)

- **Rules:** `[RT-01|P5]`..`[RT-03|P4]`
- **Contracts:**
  - Bounded stack slot promotion (`slot: stack` for non-escaping `gana <= 256 B`, `[T; N] <= 1024 B`, statically bounded `Vec<T> <= 512 B`; otherwise `slot: arena`).
  - Identical `ryu` float formatting (`-0.0 -> 0.0`, `NaN`, `inf`, `-inf`) and checked integer overflow/div-by-zero trapping with exit code `101`.
  - Bit-for-bit deterministic Wasm code generation verified across VM, Cranelift native, and `wasm32-wasip1`.
