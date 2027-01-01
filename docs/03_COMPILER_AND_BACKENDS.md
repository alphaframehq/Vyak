# 03. Compiler Pipeline & Native Backends

## Workspace Crates
- `vyak-span`: Source spans, file table, diagnostics (with shared AI/LSP `remediation_hint` & `explain_diagnostic`), `json` parser/serializer (`json_validate`, `json_has`, `json_get`, `json_set`, `json_quote`), `pqc` post-quantum cryptography (`sha3_256`, `hmac_sha3_256`, `shake256`, `ct_eq`, `kdf`, `aead_*`, `aead_*_ad`, ML-KEM-512, FORS signatures), and shared `primitives` (`ryu` float formatting + checked arithmetic).
- `vyak-lexer`: `logos`-based lexer with Unicode XID identifier validation and ASCII keyword/tag matching.
- `vyak-parser`: Recursive-descent / Pratt parser producing typed-span ASTs (including `extern "C" sutra` FFI declarations) and canonical source formatter (`fmt`).
- `vyak-hir`: HIR lowering, strict type checking, parametric generics monomorphization (`gana<T>`, `sutra<T>`, turbofish, inference), `@anuvritti` binding, `pratyahara` bitmasks, Paribhasha dispatch, and C-ABI scalar FFI validation.
- `vyak-mir`: Closure desugaring, basic-block Karaka DAG construction, 6-tag borrow checker, and bounded escape analysis.
- `vyak-vm`: Register bytecode compiler, VM execution engine, parallel Karaka DAG wave executor (`run_source_parallel`), and stateful REPL.
- `vyak-codegen-cranelift`: Cranelift IR lowering, `extern "C"` C-ABI linking, object emission, and system linker invocation against `libvyak_rt.a`.
- `vyak-codegen-llvm`: Full textual LLVM IR (`.ll`) backend (aggregates, closures, `pratyahara` variants/destructuring, `extern "C"`, mutable fields/indices, Karaka DAG order, `@vyak_rt_*` runtime calls), pure-Rust `wasm32-wasip1` WASI Preview 1 `.wasm` binary emitter with 100% builtin parity (bump linear-memory allocator, `call_indirect` closures, structs/arrays/`Vec<T>` including `vec_pop`/`vec_clear`, `match` destructuring, WASI decimal/float printing & `f64_to_str`, WASI Preview 1 file I/O, pure-WASM `std::json` + `json_set`, pure-WASM Keccak-f[1600] `pqc_sha3_256`/`pqc_hmac_sha3_256`/`pqc_kdf`/`pqc_aead_*`/`pqc_aead_*_ad`/`pqc_kem_*` ML-KEM-512/`pqc_sign_*` FORS signatures/`pqc_ct_eq`, string/bytes/hex helpers, and native WASM scalar math intrinsics), pure-Rust WASM 1.0 structural & bytecode validator (`validate_wasm32_module`), and pure-Rust in-process WASI Preview 1 VM executor (`execute_wasm32_wasip1`).
- `vyak-lsp`: Language Server Protocol server over stdio (`diagnostics`, `documentSymbol`, `formatting`, `hover`, `definition`, `completion`).

## Bounded Escape Analysis (`[RT-02|P3b]`)
- Non-escaping `gana` structs <= 256 bytes, `[T; N]` <= 1024 bytes, and `Vec<T>` with statically known capacity <= 512 bytes promote to `slot: stack`.
- Larger or escaping allocations remain in the `:adhikarana` arena (`slot: arena`).
- Inspectable via `vyak_mir::dump_mir(...)` and `vk check --dump-mir`.
