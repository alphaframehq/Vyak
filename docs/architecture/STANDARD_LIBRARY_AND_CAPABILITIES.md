# Standard Library Architecture and Capability Isolation (`std`)

Vyak provides a deterministic, capability-gated standard library embedded directly into `vyak-parser` ([stdlib.rs](file:///workspace/asai/crates/vyak-parser/src/stdlib.rs)) and backed across all 4 execution targets (`vyak-vm`, Cranelift native via `vyak-runtime`, LLVM IR, and deterministic `wasm32-wasip1`) by pure-Rust core primitives in `vyak-span`.

## 1. Modules

| Import Spec | Purpose | Required Capabilities | Secrecy Guarantees |
| --- | --- | --- | --- |
| `std/collections` | Ordered deterministic `Map<K, V>` and `Set<T>` (`BTreeMap` / `BTreeSet` semantics) | Pure (`0`) unless elements require effects | Propagates `@secret` taint to container; blocks leak sinks (`E_SEC03`) |
| `std/json` | RFC 8259 parser (`json_parse`, `json_canonical`, `json_lookup`, `json_from_map`) | Pure (`0`) | Serializing `@secret` triggers `E_SEC03_SECRET_LEAK` |
| `std/log` | Structured JSON-lines logger (`log_info`, `log_warn`, `log_error`, `log_event`, `*_ts`) | `@cap(io)` (and `@cap(clock)` for `*_ts`) | Logging `@secret` triggers `E_SEC03_SECRET_LEAK` |
| `std/http` | HTTP/1.1 client (`http_get`, `http_post`, `http_request` -> `Result<HttpResponse, str>`) | `@cap(net)` | Passing `@secret` fails with `E_SEC03_SECRET_LEAK`; Wasm denies unless allowed |
| `std/crypto` | SHA3-256/512, hybrid `Ed25519+SLH-DSA-SHAKE-128f`, `@cap(net)` ML-KEM-512, AEAD | Pure (`0`); KEM helpers require `@cap(net)` | Private keys, shared secrets, and opened plaintexts return `@secret str` |

## 2. Determinism & Zero Nondeterminism Guarantees

- `Map<K, V>` and `Set<T>` strictly maintain lexicographic / numeric `Ord` order across all backends (`map_keys`, `map_values`, `set_values` produce identical sequences regardless of insertion order). No randomized hashing is ever used in collection iteration.
- `std/json` recursively canonicalizes JSON objects in `BTreeMap` sorted-key order while preserving UTF-8, Devanagari, and emoji scalars without panicking on malformed input.
- `std/http` boundaries record responses inside `VKTR` v1 `TraceCapEvent::CapNet` (`op = 10`) events during `vk record`, enabling 100% offline `vk replay` with `allow_net: false` after external HTTP servers shut down.
