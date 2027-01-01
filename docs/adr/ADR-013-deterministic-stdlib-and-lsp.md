# ADR-013: Deterministic Standard Library (`std`) and Production `vyak-lsp`

## Context

Vyak v0.1 established deterministic execution across VM, Cranelift native, LLVM IR, and Wasm, alongside `VKTR` time-travel replay. Practical developer and AI-agent adoption requires deterministic collections, safe JSON serialization, structured logging, HTTP I/O that participates in offline replay, ergonomic PQ cryptography with automatic `@secret` taint, and full IDE tooling.

## Decision

1. **Ordered Collections (`Map<K, V>`, `Set<T>`)**: Backed strictly by `BTreeMap` / `BTreeSet` semantics keyed by deterministic `I64` / `U64` / `Bytes` discriminants carried on creation (`key_kind`), rather than hash tables.
2. **Tag-Prefixed Safe Stdlib Wrappers (`"1:"` / `"0:"`)**: Raw fallible `std/json` and `std/http` runtime primitives return `"1:<payload>"` or `"0:<error>"` strings so pure-Vyak wrappers construct native `Result<T, str>` values identically on VM, Cranelift, LLVM IR, and Wasm without ABI divergence.
3. **Host-Assisted Wasm Boundary (`vyak_std` / `vyak_http`)**: Added via lazy `ensure_host_import` so binaries not using HTTP or collections have zero import changes (`imp_shift == 0`), while HTTP enforces `policy.allow_net` and replays `TraceCapEvent::CapNet` (`op = 10`) offline.
4. **Automatic `@secret` Propagation in `std/crypto`**: Secret key and shared secret wrappers declare `-> @secret str`, integrating directly with `vyak-mir` taint analysis and `E_SEC01..03` / Wasm zeroization without breaking backwards compatibility on `std/pqc`.
5. **Direct Compiler-Backed LSP (`vyak-lsp`)**: `vyak-lsp` invokes `vyak-parser`, `vyak-hir`, `vyak-mir`, and `vyak-span` directly with UTF-16 offset conversion and `WorkspaceEdit` code actions.

## Consequences

- Zero duplicated JSON canonicalization or HTTP client code (`vyak-span` serves VM, runtime, and Wasm host).
- Existing lockfiles (`examples/pq_secure_chat/vk.lock`) remain unchanged because `std/prelude`, `std/option`, `std/result`, and `std/pqc` sources are preserved byte-for-byte.
