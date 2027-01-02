# ADR-010: Refinement Types (`where`) and Design-by-Contract (`@requires` / `@ensures`)

## Context

Vyak enforces static memory safety (6-tag Karaka ownership), effect isolation (`@pure` / `@cap(...)`), and constant-time secret handling (`@secret`). However, domain invariants such as port ranges, non-empty strings, divisor non-zero preconditions, and post-return guarantees previously relied on ad-hoc runtime branches that were neither uniform across type aliases nor stripped from debug-only paths.

## Decision

1. **Contextual Syntax without Keyword Pollution:** Parse `type <Name> = <BaseType> where <PredicateExpr>` and `@requires(...)` / `@ensures(...)` contextually in `vyak-parser`, keeping `type`, `where`, `self`, and `result` non-reserved outside predicate/contract scopes.
2. **Typed Representation & Purity Gate:** Track refined type IDs (`ref_id`) alongside base `Ty` in `vyak-hir` (checking predicates as `bool`), and validate strict purity (`E_REF02_IMPURE_PREDICATE`, `E_CON03_IMPURE_CONTRACT`) plus constant folding (`E_REF01_REFINEMENT_VIOLATION`) in `vyak-mir::contract`.
3. **Unified `MirStmt::Assert` Across All Backends & `--sealed` Mode:** Lower dynamic refinement checks, entry `@requires` (`E_CON01_PRECONDITION_FAILED`), and multi-exit `@ensures` (`E_CON02_POSTCONDITION_FAILED`) into first-class `MirStmt::Assert` nodes executed identically in `vyak-vm`, `vyak-codegen-cranelift`, `vyak-codegen-llvm` (`llvm-ir` and `wasm32-wasip1`, including `--sealed` CFF state machines) with zero test-vs-production divergence.

## Consequences

- Static constant violations fail loudly during compilation before emission (`E_REF01_REFINEMENT_VIOLATION`).
- Dynamic violations trap cleanly with stable diagnostic codes and exit code `101` on all backends.
- Constant-time `@secret` checks (`E_SEC01`/`E_SEC02`/`E_SEC03`) govern contract predicates identically to user branches.
