# Refinement Types (`where`) & Design-by-Contract (`@requires` / `@ensures`)

## 1. Refinement Types (`type <Name> = <BaseType> where <PredicateExpr>`)

Vyak supports predicate-constrained value refinements compiled across Lexer, Parser, HIR, MIR, VM, Cranelift Native, LLVM IR, and WebAssembly (`wasm32-wasip1`):

```vyak
type Port = i64 where self >= 1 && self <= 65535;
type NonEmptyStr = str where len(self) > 0;
```

- **Scoping & Typing:** The implicit subject binding `self` has the refined base type (`<BaseType>`). The predicate `<PredicateExpr>` must type-check as `bool`.
- **Generic `len(x)` Helper:** Works uniformly over `str`, `bytes`, `Vec<T>`, and fixed arrays `[T; N]` across all backends.
- **Purity Enforcement (`E_REF02_IMPURE_PREDICATE`):** Predicates inside `where` must be strictly `@pure`. Calling I/O, filesystem, network, clock, RNG, state, mutating `Vec` intrinsics, or `extern` routines rejects compilation with `E_REF02_IMPURE_PREDICATE`.
- **Static + Runtime Parity (`E_REF01_REFINEMENT_VIOLATION`):**
  1. **Compile-Time Folding:** Constant bindings, literal arguments, `const` items, and statically foldable expressions violating `where` fail at compile time with `E_REF01_REFINEMENT_VIOLATION`.
  2. **Deterministic Runtime Traps:** Dynamic values assigned to refined locals/fields, passed to refined parameters, or returned from refined `sutra` signatures emit deterministic MIR `Assert` checks that trap identically with `E_REF01_REFINEMENT_VIOLATION` (`exit 101`) across VM, Cranelift, and Wasm—including `--sealed` builds.

---

## 2. Design-by-Contract (`@requires` / `@ensures`)

Function contracts specify deterministic preconditions and postconditions directly on `sutra` items:

```vyak
@pure
@requires(b > 0)
@ensures(result >= 0 && result <= a)
sutra checked_div(a:karma: i64, b:karma: i64) -> i64 {
    phala a / b;
}
```

- **Scoping:** `@requires(<bool>)` binds all function parameters in scope. `@ensures(<bool>)` binds all function parameters plus `result` (matching the return type). Multiple `@requires` / `@ensures` clauses are checked in declaration order.
- **Purity (`E_CON03_IMPURE_CONTRACT`):** Both `@requires` and `@ensures` clauses must be strictly `@pure` and evaluate to `bool`. Any impure call fails at compile time with `E_CON03_IMPURE_CONTRACT`.
- **Zero Test-to-Production Drift (`E_CON01_PRECONDITION_FAILED`, `E_CON02_POSTCONDITION_FAILED`):**
  - `@requires` clauses execute immediately on function entry before body statements, trapping with `E_CON01_PRECONDITION_FAILED`.
  - `@ensures` clauses execute on **every** exit path (`phala` in any branch or implicit `unit` fallthrough), trapping with `E_CON02_POSTCONDITION_FAILED`.
  - Contracts are active in normal, VM, Cranelift, Wasm, and `--sealed` CFF builds without conditional test-only compilation flags.
- **`@secret` Constant-Time Safety:** Contracts over functions taking `@secret` parameters pass through `vyak_mir::secret`, rejecting secret-dependent branching (`E_SEC01_SECRET_BRANCH`) and secret I/O leaks (`E_SEC03_SECRET_LEAK`) while ensuring trap messages contain no secret runtime values.
