# Changelog

All notable releases and engineering milestones of **Vyak (`.vk`)**.

## [1.0.0-rc1] - 2026-12-29

### Security Hardening & Red-Team Audit (Phase F)
- **Transitive `@secret` Fixed-Point Taint Verifier (`vyak-mir/src/secret.rs`)**: Fixed loop back-edge taint propagation (`chakra`), forbade `@secret` closure captures (`MakeClosure`, `E_SEC03_SECRET_LEAK`), blocked `:karta` parameter write-back leaks (`Assign`, `VecPush`, `MapInsert`, `SetInsert`), and locked 10+ bypass vectors behind permanent tests.
- **Hostile Input DoS & Fuzz Hardening (`vyak-span`, `vyak-codegen-llvm`)**: Added `MAX_JSON_DEPTH = 64` recursion guard in `json.rs`, bounded speculative decompression allocation in `vkb.rs`, expanded truncated/corrupt/oversized fuzz tests across `VYKB` and `VKTR` parsers, and added Wasm `memory.grow` exhaustion + OOB store trap tests in `wasm_exec.rs`.
- **Strict Hardware TEE & Null-Spawn Safety (`vyak-span/src/attest.rs`, `vyak-runtime/src/lib.rs`)**: Hardened `SimAttestationProvider::strict_hardware_verifier` to reject any simulator-rooted quote including forged non-`Simulated` modes (`E_ATTEST_INVALID`), added null function-pointer guard in `vyak_rt_spawn`, and audited all workspace `unsafe` sites (`0` outside `crates/vyak-runtime/src/lib.rs`, where all `43` `unsafe` blocks carry explicit `// SAFETY:` comments).
- **Open Security Challenge Kit (`security-challenge/`)**: Added `THREAT_MODEL.md`, `CHALLENGE_RULES.md`, deterministic fixtures (`t1`–`t5`), signed sealed release `.vkb` + `.vktr` artifacts, and automated `verify_challenges.py` harness.

### Cryptography, Refinement Types, Optimizer & Runtime (Phases A–C)
- **Post-Quantum Upgrade & KATs (`vyak-span::pqc`)**: Replaced few-time FORS signatures with stateless FIPS 205 `SLH-DSA-SHAKE-128f` paired with RFC 8032 KAT-verified `Ed25519` hybrid signing (`vk keygen --pq`, `vk pkg sign/verify`), `--release --sealed` control-flow-flattened binaries, Wasm/native Anti-DSE `@secret` scrubbing, and Wasm Component Canonical ABI interop (`vk wit`).
- **Refinements & Contracts (`vyak-hir`, `vyak-mir`)**: Added `where` refinement subtypes and `@requires`/`@ensures`/`@pure` Design-by-Contract checking, plus MIR `-O2`/`-O3` inline expansion and contract guard elision (`04_contract_elision` 1.46x VM speedup).
- **Cross-Language Sustained Benchmarks (`benchmarks/`, `docs/benchmarks/BENCHMARK_REPORT.md`)**: Expanded suite with `06_sieve_large` (`N=1M`), `07_json_heavy` (10k JSON parse/canonicalize/lookup), and `08_conc_pipeline` (structured concurrency bounded-16 pipeline), plus TLS `TASK_QUANTA` fast path (`SCHED_QUANTA = 2048`) in `vyak-runtime` yielding >20x native concurrency speedup.

### Concurrency, Time-Travel Replay, Stdlib & IDE Ecosystem (Phases D–E)
- **Deterministic Concurrency & `.vktr` Replay (`vyak-vm`, `vyak-runtime`, `vyak-codegen-*`, `vyak-cli`)**: Implemented `scope`/`spawn`/`chan<T>`/`send`/`recv`/`join`/`yield_task`, cooperative baton scheduler, `clock_now_ns`/`rng_i64` capabilities, and `vk record` / `vk replay --step --inspect` with automatic `@secret` trace redaction (`***REDACTED_SECRET***`).
- **Standard Library & Tooling (`std/*`, `vyak-lsp`, `editors/vscode-vyak`)**: Added `std/collections`, `std/json`, `std/log`, `std/http`, `std/crypto`, showcase `examples/deterministic_api_service`, full LSP handlers, and VS Code extension package.

## [0.1.0] - 2026-12-22

### Language & Compiler Pipeline
- Lexer & Parser (`vyak-lexer`, `vyak-parser`): ASCII keywords/Vibhakti tags, Unicode XID identifiers (including Devanagari), `import` module resolution, `extern "C"` declarations, canonical `vk fmt` formatter.
- HIR & Type System (`vyak-hir`): Strict static typing (`as` explicit casts), parametric generics monomorphization (`gana<T>`, `pratyahara<T>`, `sutra<T>`), `@anuvritti` context bindings, `pratyahara` bitmask subtyping, Paribhasha dispatch (`pratishedha`, `apavada`, `@priority`).
- MIR, Karaka Ownership & Escape Analysis (`vyak-mir`): Closure-to-`gana`+`sutra` desugaring, basic-block Karaka dependency DAG with cycle detection (`E_DG01_CYCLE`), 6-tag flow-sensitive borrow checker (`:karta`, `:karma`, `:karana`, `:sampradana`, `:apadana`, `:adhikarana`), and bounded stack-promotion escape analysis.

### Backends & Deterministic Runtime
- Bytecode VM (`vyak-vm`): Register VM, sequential & parallel Karaka DAG wave execution (`vk run --parallel`), and interactive REPL (`vk repl`).
- Deterministic Runtime (`vyak-runtime`): Bump `:adhikarana` arena (`libvyak_rt.a`) with `O(1)` region reset, overflow-safe `Vec<T>` & arena math, `ryu` float formatting, and checked arithmetic panics (`exit 101`).
- Native Cranelift Backend (`vyak-codegen-cranelift`): AOT native executable emission with `extern "C"` linking and `Vec<f64>`/`f64` parity.
- LLVM & WebAssembly Backend (`vyak-codegen-llvm`): Textual LLVM IR (`.ll`) emitter, pure-Rust `wasm32-wasip1` WASI Preview 1 binary emitter with 100% builtin and `[RT-03]` checked-arithmetic parity (including `f64_to_str`, `std::json` + `json_set`, WASI fs, `Vec<T>`, FORS signatures, and ML-KEM-512), WASM bytecode structural validator (`validate_wasm32_module`), and in-process WASI Preview 1 VM (`execute_wasm32_wasip1`).

### Post-Quantum Cryptography (`vyak-span::pqc` & `std/pqc`)
- Pure-Rust (`#![forbid(unsafe_code)]`) FIPS 202 `SHA3-256` / `SHAKE256`, RFC 2104 `HMAC-SHA3-256`, constant-time equality (`ct_eq`), domain-separated `kdf`, Encrypt-then-MAC AEAD + associated data (`pqc_aead_*`), stateless FORS signatures (`pqc_sign_*`), Module-LWE ML-KEM-512 (`pqc_kem_*`), explicit secret buffer/polynomial zeroization, and high-level `std/pqc` `PqEnvelope`.

### Developer & AI-Agent Tooling (`vk`, `vyak-lsp`)
- Simultaneous verification CLI (`vk verify --locked --backend vm|native|wasm|both|all --json --sign-seed --verify-sig`), differential test runner (`vk test --backend all --json`), schema introspection (`vk schema --json`), API docs (`vk doc --json`), diagnostic guide (`vk explain --json`), lockfile attestation (`vk lock`), MCP server (`vk mcp`), and LSP server (`vk lsp`).

### Open-Source Release
- Added MIT [LICENSE](LICENSE), [README.md](README.md), [AGENTS.md](AGENTS.md), [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), [SECURITY.md](SECURITY.md), and GitHub issue/PR templates.
