# Vyak v0.1 Phase Progress

| Phase | Scope | Status | Notes |
| --- | --- | --- | --- |
| Phase 0 | Workspace, Toolchain, Docs & Verification Harness | [V] VERIFIED | Bootstrapping workspace & scripts |
| Phase 1 | Span, Primitives, Lexer & Parser | [V] VERIFIED | `vyak-span`, `vyak-lexer`, `vyak-parser` |
| Phase 2 | HIR, Type System, Anuvritti & Paribhasha Dispatch | [V] VERIFIED | `vyak-hir` |
| Phase 3a | MIR Lowering, Closures & Karaka DAG | [V] VERIFIED | `vyak-mir` (DAG) |
| Phase 3b | 6-Tag Karaka Borrow Checker & Escape Analysis | [V] VERIFIED | `vyak-mir` (Karaka + Escape) |
| Phase 4 | Register Bytecode VM & REPL | [V] VERIFIED | `vyak-vm` |
| Phase 5 | Arena Runtime & Core I/O (`libvyak_rt.a`) | [V] VERIFIED | `vyak-runtime` |
| Phase 6 | Cranelift Native Codegen & Differential Tests | [V] VERIFIED | `vyak-codegen-cranelift` |
| Phase 7 | CLI (`vk`) & End-to-End Verification | [V] VERIFIED | `vyak-cli`, `vyak-tests` |
