# Vyak v0.1 Master Task List

## Phase 0 -- Workspace, Toolchain, Docs & Verification Harness
- [V] P0-01: Initialize Rust workspace, lints, `rust-toolchain.toml`, `Cargo.lock`, and crate skeletons
- [V] P0-02: Author `SPEC.md`, `ADR.md`, `ROADMAP_V02.md`, `docs/*.md`, and PDF generator (`docs/VYAK_MASTER_GUIDE.pdf`)
- [V] P0-03: Implement verification harness (`scripts/verify_gate.sh`, `promote_gate.py`, `check_coverage.py`, `check_seeded_bugs.sh`)

## Phase 1 -- Span, Shared Primitives, Lexer & Parser (`vyak-span`, `vyak-lexer`, `vyak-parser`)
- [V] P1-01: Implement `vyak-span` (`Span`, `FileId`, diagnostics, and `primitives` module with `ryu` & checked arithmetic)
- [V] P1-02: Implement `vyak-lexer` (`logos` lexer, `[GR-01|P1]` keywords/primitives, `[GR-03|P1]` Vibhakti tags, `[GR-05|P1]` Unicode XID identifiers)
- [V] P1-03: Implement `vyak-parser` (AST, `gana`, `pratyahara`, `[T; N]`, `Vec<T>`, closures, call-site Karaka tags `[GR-04|P1]`, `@anuvritti`, `pratishedha`, `@priority`, property tests)

## Phase 2 -- HIR, Static Type System, Anuvritti, Pratyahara & Paribhasha Dispatch (`vyak-hir`)
- [V] P2-01: Implement HIR lowering, `[TY-01|P2]` strict typing & explicit `as` casts
- [V] P2-02: Implement `[TY-02|P2]` `@anuvritti` lexical context binding (`E_TY02_ANUVRITTI`)
- [V] P2-03: Implement `[TY-03|P2]` `pratyahara` `u64` / `[u64; N]` bitmask subtyping & `[TY-04|P2]` Paribhasha dispatch (`E_TY04_AMBIGUOUS_DISPATCH`)
- [V] P2-04: Commit Phase 2 mutant patches (`crates/vyak-tests/mutants/gate-2/`) and conformance/coverage tests

## Phase 3a -- MIR Lowering, Closure Desugaring & Order-Independent Karaka DAG (`vyak-mir`)
- [V] P3a-01: Implement MIR lowering & `[GR-02|P1]` closure-to-`gana`+`sutra` desugaring
- [V] P3a-02: Implement `[DG-01|P3a]` basic-block Karaka DAG construction & cycle detection (`E_DG01_CYCLE`)
- [V] P3a-03: Implement `[DG-03|P3a]` read-after-write barriers & `[DG-04|P3a]` effect barriers + deterministic panic ordering
- [V] P3a-04: Commit Phase 3a mutant patches (`crates/vyak-tests/mutants/gate-3a/`) and property tests

## Phase 3b -- Six-Tag Karaka Ownership, Borrow Checker & Escape Analysis (`vyak-mir`)
- [V] P3b-01: Implement `[KR-01|P3b]`..`[KR-06|P3b]` & `[DG-02|P3a]` order-independent 6-tag Karaka borrow checker (`E_KR02`, `E_KR05`, `E_KR06`)
- [V] P3b-02: Implement `[KR-07|P3b]` `MaybeMoved` branch join (`E_KR07_MAYBE_MOVED`) & `[KR-08|P3b]` loop move restriction (`E_KR08_MOVE_IN_LOOP`)
- [V] P3b-03: Implement `[RT-02|P3b]` bounded escape analysis (`slot: stack` / `slot: arena`) & `vyak_mir::dump_mir`
- [V] P3b-04: Commit Phase 3b mutant patches (`crates/vyak-tests/mutants/gate-3b/`) and borrow-fail test suite

## Phase 4 -- Register Bytecode VM & REPL (`vyak-vm`)
- [V] P4-01: Implement MIR-to-register bytecode compiler & VM execution engine
- [V] P4-02: Integrate `[RT-03|P4]` `vyak_span::primitives` (`ryu` float formatting & checked integer math exit `101`)
- [V] P4-03: Implement library REPL state & conformance suite (`crates/vyak-tests/tests/conformance.rs`)

## Phase 5 -- Arena-Backed Deterministic Runtime & Core I/O (`vyak-runtime`)
- [V] P5-01: Implement `[RT-01|P5]` `:adhikarana` bump-pointer arena allocator & `O(1)` region cleanup (`libvyak_rt.a`)
- [V] P5-02: Implement C ABI runtime hooks (`print`, `println`, `read_file`, `write_file`, `Vec<T>`, panic exit `101`, `ryu` formatting) with `// SAFETY:` invariants

## Phase 6 -- Cranelift Native Codegen & Differential Provenance (`vyak-codegen-cranelift`)
- [V] P6-01: Implement Cranelift IR translation for MIR, closures, aggregates, checked arithmetic, and `vyak_rt` runtime calls
- [V] P6-02: Implement object emission & native linker integration (`VYAK_RT_LIB` / `target/debug/libvyak_rt.a`)
- [V] P6-03: Implement differential test suite (`diff_backends.rs`), `backend_provenance.json`, and Phase 6 mutant patches

## Phase 7 -- CLI (`vyak-cli`) & Full End-to-End Verification (`vyak-tests`)
- [V] P7-01: Implement `vyak-cli` (`lib.rs` `run_cli` + `main.rs`): `vk run`, `vk build`, `vk check [--dump-mir]`, `vk repl`, `vk test`
- [V] P7-02: Complete end-to-end UTF-8 Devanagari/Latin conformance fixtures, CLI tests, `VERIFICATION_REPORT.md`, and final Gate 7 signoff
