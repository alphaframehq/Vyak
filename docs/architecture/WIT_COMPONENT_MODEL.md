# Wasm Component Model (WIT) & Wasm-Native Package Manager

## 1. WIT Interface Alignment (`vyak_codegen_llvm::wit`)

Vyak aligns statically exported and imported interfaces with **WebAssembly Interface Types (WIT)**:

| Vyak Type | WIT Type | Canonical ABI Flat Rep |
|---|---|---|
| `i32` | `s32` | `i32` |
| `i64` | `s64` | `i64` |
| `u32` | `u32` | `u32` |
| `u64` | `u64` | `u64` |
| `f64` | `f64` | `f64` |
| `bool` | `bool` | `i32` |
| `str` | `string` | `(ptr: i32, len: i32)` + `cabi_realloc` |
| `bytes` | `list<u8>` | `(ptr: i32, len: i32)` |
| `Vec<T>` | `list<T>` | `(ptr: i32, len: i32)` |
| `gana` | `record` | flattened Canonical ABI struct fields |
| `pratyahara` | `variant` | `(discriminant: i32, payload...)` |

### Supported Interop Workflows
- **Exporting Vyak as a WIT Component (`vk build --emit wit` / `vk wit generate`):**
  Synthesizes a deterministic `.wit` world declaring required capabilities (`wasi:io`, `wasi:filesystem`, `wasi:clocks`, `vyak:crypto`) and exported interfaces (`gana` records, `pratyahara` variants, `sutra` signatures).
- **Importing & Executing External Rust / C / JS / Python Wasm Components (`vk wit bind <file.wit>` + `vk pkg add`):**
  Strictly parses textual WIT definitions (`interface`, `func`, `record`, `variant`, `list<...>`, `option<...>`, `result<...>`, `use ...`) — failing loudly with `E_WIT_PARSE` on malformed syntax — and emits ready-to-import Vyak `.vk` `extern "wit:..."` bindings executed via Canonical ABI memory lifting/lowering across isolated `.wasm` instances via `cabi_realloc`. Unlinked runtime imports fail loudly with `E_WASM_UNRESOLVED_IMPORT`.

---

## 2. Custom Wasm-Native Package Manager (`vk pkg`)

Independent of Cargo and npm, `vk pkg` resolves, caches, verifies, and locks `.wasm` + `.wit` components natively:

- **Content-Addressed Cache:** Stored under `<project>/.vyak/cache/<sha3_256>/component.wasm` (+ `component.wit` when present).
- **Manifest & Hermetic Lockfile (`vyak.toml` + `vk.lock`):**
  - `vyak.toml` tracks `[wasm_components]` entries (`name = { sha3_256 = "...", path = ".vyak/cache/.../component.wasm", wit = "..." }`).
  - `vk.lock` pins both `.vk` source digests and component SHA3-256 checksums + optional FORS post-quantum signatures.
- **Commands:**
  - `vk pkg pack [file.vk|dir] [-o out.vkb] [--wit]` — compiles `.wasm`, packs compressed `.vkb` container + `.wit`.
  - `vk pkg add <name> <path.wasm|dir> [--wit <file.wit>]` — validates `.wasm` (and `.wit`), computes SHA3-256, stores in `.vyak/cache/`, updates `vyak.toml` and `vk.lock`.
  - `vk pkg fetch [--locked]` — verifies cached components match `vk.lock` SHA3-256 hashes bit-for-bit (`E_PKG_DIGEST_MISMATCH` on tamper or missing artifact).
  - `vk pkg list [--json]` / `vk pkg verify [--json]`.
