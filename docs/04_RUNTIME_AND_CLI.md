# 04. Deterministic Runtime & CLI (`vyak-runtime`, `vyak-cli`)

## Arena Runtime (`libvyak_rt.a`)
- `crates/vyak-runtime` compiles as both `rlib` and `staticlib` (`libvyak_rt.a`).
- Provides bump-pointer `:adhikarana` arena allocation freed in `O(1)` at region exit.
- Exposes deterministic core I/O (`print`, `println`, `read_file`, `write_file`), extended filesystem builtins (`file_exists`, `append_file`, `delete_file`, `create_dir`), `std::json` builtins (`json_validate`, `json_has`, `json_get`, `json_set`, `json_quote`), string/parse/bytes helpers (`str_len`, `str_concat`, `str_contains`, `str_starts_with`, `str_ends_with`, `str_replace`, `str_trim`, `str_split`, `str_slice`, `str_index_of`, `parse_i64`, `i64_to_str`, `f64_to_str`, `bytes_from_str`, `bytes_to_str`, `bytes_to_hex`, `bytes_from_hex`, `bytes_len`, `bytes_get`), `Vec<T>` ops (`vec_new`, `vec_with_capacity`, `vec_push`, `vec_pop`, `vec_clear`, `vec_len`, `vec_get`), post-quantum security (`pqc_sha3_256`, `pqc_hmac_sha3_256`, `pqc_ct_eq`, `pqc_kdf`, `pqc_aead_*`, `pqc_aead_*_ad`, `pqc_kem_*` ML-KEM-512, `pqc_sign_*` FORS), `ryu` float formatting (`-0.0` -> `0.0`, `NaN`, `inf`, `-inf`), and checked-arithmetic panic (`exit(101)`).
- Only `vyak-runtime` permits `unsafe` code, with `#![deny(clippy::undocumented_unsafe_blocks)]` and `// SAFETY:` comments on every block.

## CLI (`vk`)
- `vk new <dir>` / `vk init [dir]`: Scaffolds a Vyak project with `vyak.toml`, `src/main.vk`, and `tests/smoke.vk`.
- `vk lock [file.vk|dir] [--check] [--sign-seed <seed>] [--json]`: Computes SHA3-256 digests over the resolved import graph (`vyak.toml`, `src/*.vk`, path deps, `std/*`) into `vk.lock`, optionally signed with FORS post-quantum signatures.
- `vk verify [file.vk|dir] [--json] [--locked] [--backend vm|native|wasm|both|all] [--parallel] [--sign-seed <seed>] [--verify-sig <pk:sig>]`: AI-agent simultaneous coding & verification command running parse, HIR, Karaka borrow/DAG check, `vk.lock` integrity verification, single-backend or 2/3-way (`both`/`all` = VM vs native vs WASI `.wasm`) differential execution, remediation hints (`hint`), `sha3-256` source integrity digest, and FORS post-quantum signed attestation in one structured JSON response.
- `vk doc [file.vk|dir] [--json]`: Extracts API documentation (sutras with Karaka Vibhakti parameter roles, `gana`, `pratyahara`, `const`, `extern "C"`) as Markdown or machine-readable JSON.
- `vk explain [<CODE>|--list] [--json]`: Explains compiler/Karaka diagnostic codes with cause, remediation hints, and before/after examples.
- `vk schema [--json]`: Emits machine-readable JSON language schema (keywords, primitives, Vibhakti tags, `pqc_*`, `bytes_*`, `json_*`, `vec_*`, string builtins) for AI coding agents.
- `vk run [file.vk|dir] [--backend vm|native|wasm] [--parallel]`: Compiles and executes via sequential/parallel Karaka DAG VM, native Cranelift backend, or in-process WASI Preview 1 `.wasm` VM (auto-resolving `vyak.toml`).
- `vk build [file.vk|dir] [--emit llvm-ir] [--target native|wasm32-wasip1] [-o <out>]`: Compiles a standalone native binary (Cranelift + `libvyak_rt.a`), emits textual LLVM IR (`.ll`), or emits a WASI Preview 1 `.wasm` module.
- `vk check [file.vk|dir] [--dump-mir] [--json]`: Runs lexer, parser, HIR typechecker, and MIR Karaka borrow/escape analysis.
- `vk fmt <path> [--check]`: Formats `.vk` files or checks canonical formatting.
- `vk bench <file.vk> [--iters N] [--warmup N] [--json]` times VM, Wasm and native Cranelift. Use positive iterations and nonnegative warmups. Every execution must match the first VM exit and stdout bytes. For a fixed expected answer and LLVM, use the [paired suite](benchmarks/NATIVE_COMPARISON.md).
- `vk lsp`: Starts the `vyak-lsp` JSON-RPC language server over stdio.
- `vk mcp`: Starts the Model Context Protocol (`vyak-mcp`) stdio server exposing `vyak_new`, `vyak_fmt`, `vyak_schema`, `vyak_doc`, `vyak_explain`, `vyak_lock`, `vyak_verify`, `vyak_check`, `vyak_run`, `vyak_build`, and `vyak_test` tools to AI coding agents.
- `vk repl`: Starts interactive library-backed VM REPL.
- `vk test [path] [--backend vm|native|wasm|both|all] [--parallel] [--json]`: Executes `.vk` test files on VM, Cranelift native, `wasm32-wasip1`, or differentially across `both` (`vm`+`native`) or `all` (`vm`+`native`+`wasm`) with `// expect-exit:`, `// expect-stdout:`, and `// expect-stdout-contains:` assertions.
