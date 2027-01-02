# 01. Vyak Language Specification & Surface Syntax

## Overview
Vyak (`.vk`) is a standalone, statically typed, zero-GC compiled programming language grounded in Paninian Karaka role semantics. Every function call explicitly marks argument ownership and borrow roles at the call site, enabling deterministic order-independent DAG scheduling inside basic blocks without manual lifetime annotations.

## Lexical Structure & Keywords
- Keywords: `sutra`, `gana`, `pratyahara`, `anuvritti`, `apavada`, `pratishedha`, `yadi`, `anyatha`, `chakra`, `phala`, `let`, `const`, `as`.
- Primitive types: `i32`, `i64`, `u32`, `u64`, `f64`, `bool`, `str`, `bytes`, `unit`.
- Identifiers follow Unicode XID start/continue rules (supporting Devanagari and Latin identifiers in `.vk` programs), while keywords and Vibhakti tags remain strictly ASCII.

## Data Types & Aggregates
- `gana`: Product struct types, e.g. `gana Point { x: f64, y: f64 }` and monomorphized generic structs `gana Boxed<T> { val: T }`.
- Parametric Polymorphism (Generics): `sutra` functions, `gana` structs, and `pratyahara` unions support `<T, U, ...>` type parameters (`sutra id<T>(x:karma: T) -> T`), turbofish explicit application (`id::<str>("ok":karma)`, `Boxed::<i64> { val: 42 }`, `Res::<i64, str>::Ok(22)`), and call-site / struct-literal / variant / match type inference lowered via HIR monomorphization.
- `pratyahara`: Tagged sum unions and trait sets, e.g. `pratyahara Shape { Circle(f64), Rect(f64, f64) }` and monomorphized generic unions `pratyahara Opt<T> { Some(T), None }`. Up to 64 members encode in a single `u64` bitmask; larger unions spill deterministically to a sorted `[u64; N]` bitset. Values destructure via `match scrut { Shape::Circle(r) => ..., _ => ... }`.
- Multi-file Modules & Package Dependencies: Contextual `import "path/to/module.vk";` resolves recursive relative modules with cycle detection (`E_IMPORT_CYCLE`), `@pkg` / package imports declared under `[dependencies]` in ancestor `vyak.toml` manifests, and embedded standard modules (`import "std/option";`, `"std/result";`, `"std/pqc";`, `"std/prelude";`).
- `[T; N]`: Fixed-size arrays.
- `Vec<T>`: Region-allocated dynamic arrays.
- Closures: `|x:karana| -> i64 { ... }` capture outer bindings via `:karma` move or `:karana` borrow and desugar in MIR to an anonymous `gana` environment plus `sutra` function pointer.

## Anuvritti & Paribhasha Dispatch
- `@anuvritti`: Parent-scope bindings marked `@anuvritti` bind automatically to matching `@anuvritti` parameters in child `sutra` calls (`E_TY02_ANUVRITTI` on missing or duplicate bindings).
- Overloaded `sutra` dispatch resolves statically in strict order:
  1. `pratishedha` compile-time `const`-evaluable boolean guards.
  2. `apavada` specificity (concrete type > bitmask union > wildcard).
  3. Paratva priority (higher `@priority(N)` wins, else later lexical declaration; identical priority + specificity produces `E_TY04_AMBIGUOUS_DISPATCH`).
