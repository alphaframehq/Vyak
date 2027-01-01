# Architectural Decision Records (ADR)

## ADR-001: Toolchain Pin & Host Environment
- **Decision:** Pin `rust-toolchain.toml` to `1.88.0` (`rustfmt`, `clippy`) and commit `Cargo.lock` in Phase 0.
- **Rationale:** Ensures deterministic Rust compilation (supporting `edition2024` transitive dependencies such as `indexmap 2.15` and `proptest 1.12`) and identical crate resolution across Builder and Verifier worktrees.

## ADR-002: `vyak-runtime` `unsafe` Policy & Static Library Discovery
- **Decision:** Only `crates/vyak-runtime` sets `#![allow(unsafe_code)]` alongside `#![deny(clippy::undocumented_unsafe_blocks)]`; all other workspace crates declare `#![forbid(unsafe_code)]`. `crates/vyak-runtime/Cargo.toml` defines `[lib] name = "vyak_rt"` and `crate-type = ["rlib", "staticlib"]`, producing `target/debug/libvyak_rt.a` (or `vyak_rt.lib` on Windows).
- **Linker Discovery:** Native linkers invoked by `vyak-codegen-cranelift` and `vyak-cli` check `VYAK_RT_LIB` first (exact path to `libvyak_rt.a`), then `<exe_dir>/libvyak_rt.a`, `<workspace_root>/target/debug/libvyak_rt.a`, and `<workspace_root>/target/release/libvyak_rt.a`.

## ADR-003: Concrete Syntax & Surface Grammar Conventions
- **Decision:** Statements terminate with `;` or block delimiters `{ ... }` (optional trailing `;` on last expression before `}` if returning via `phala`).
- **Function Signatures:** `sutra name(param: role: Type, ...) -> RetType { ... }` (or `@anuvritti param: role: Type` for lexical context parameters, `@priority(N)` / `pratishedha(const_expr)` / `apavada` attributes before `sutra`).
- **Bindings:** `let mut_or_role name: Type = expr;` or `let name: role = expr;` and `let @anuvritti name: Type = expr;`, `const NAME: Type = expr;`.
- **Entry Point:** Executable `.vk` programs define `sutra main() -> i64` or `sutra main() -> unit` (returning `0` on `unit`, or exiting with the integer status modulo 256 if `i64`/`i32` returned, or exit code `0` for normal `main` completion when stdout-based; `main() -> i64` sets exit code or `main() -> unit` exits `0`; specifically `main` returning `i64`/`i32` exits with that code while `unit` exits `0`).
- **Sub-View Extraction:** `let view: karana = expr:apadana;` or `slice(src:apadana, start, len)` / `field(src:apadana)` or `src.field:apadana`.
- **Control Flow:** `yadi cond { ... } anyatha { ... }` (and `anyatha yadi`), `chakra cond { ... }` (`while` loop), `phala expr;` (`return expr;`).
- **Builtins:** `print(x:karana)`, `println(x:karana)`, `read_file(path:karana) -> str`, `write_file(path:karana, content:karana) -> unit`, `vec_new() -> Vec<T>`, `vec_with_capacity(cap) -> Vec<T>`, `vec_push(v:karta, item:karma)`, `vec_len(v:karana) -> i64`, `vec_get(v:karana, idx:karana) -> T`.

## ADR-004: Differential Runtime ABI & Value Representation
- **Decision:** Native Cranelift binaries and `vyak-vm` share `vyak_span::primitives` semantics for checked integer arithmetic (exit code `101` on overflow/div-by-zero) and `ryu` float formatting (`-0.0` -> `0.0`, `NaN`, `inf`, `-inf`).
- **Runtime C ABI (`libvyak_rt.a`):** Uses explicit pointer+length `(ptr, len)` or opaque arena handles (`u64` / `*mut VyakArena`) allocated via bump-pointer arena freed on region exit, plus `vyak_rt_panic(msg_ptr, msg_len)` exiting with status `101`.

## ADR-005: Paribhasha Overload Resolution Tie-Breaking (`[TY-04|P2]`)
- **Decision:** Overloaded `sutra` candidates filter first by arity, parameter type compatibility (concrete / `pratyahara` bitmask subset / `_` wildcard), and `pratishedha` `const`-evaluable boolean guards. Remaining candidates rank by Apavada specificity tuple `(concrete_count, union_count, is_apavada)`. Ties break by Paratva: explicit `@priority(N)` outranks unannotated candidates; if two tied candidates both specify identical `@priority(N)`, compilation fails with `E_TY04_AMBIGUOUS_DISPATCH`; if neither specifies `@priority`, the later lexical declaration wins.
