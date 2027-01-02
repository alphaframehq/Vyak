# Vyak (`.vk`) `v1.0.0-rc1`

**Vyak** is an open-source, statically typed, zero-GC compiled programming language and end-to-end toolchain built in Rust for **human developers and autonomous AI coding agents**.

Inspired by Pāṇinian *Vyākaraṇa* grammar and semantic Kāraka role theory, Vyak replaces ambient implicit mutation with explicit 6-tag Kāraka ownership and capability roles at every call site—enabling deterministic parallel DAG scheduling, bounded stack promotion, constant-time `@secret` taint isolation, post-quantum cryptography, time-travel deterministic replay, and multi-backend verification out of the box.

## Why Vyak Exists

1. **Deterministic Safety Without GC**: A 6-tag flow-sensitive Kāraka borrow model (`:karta`, `:karma`, `:karana`, `:sampradana`, `:apadana`, `:adhikarana`), strict static typing (`as` casts only), refinement types (`where`) & `@requires`/`@ensures` Design-by-Contract with MIR `-O3` elision, checked integer arithmetic (`exit 101`), and an `O(1)` resettable bump arena (`vyak-runtime`).
2. **AI-Agent & Developer Native Tooling**: First-class JSON machine contracts (`vk schema --json`, `vk doc --json`, `vk explain --json`), simultaneous check + 3-way differential verification + lockfile checking (`vk verify --locked --backend all --json`), MCP server (`vk mcp`), VS Code extension (`editors/vscode-vyak/`), and full LSP server (`vk lsp`).
3. **Zero-Drift Multi-Backend Parity**: Bytecode VM (`vyak-vm`), Native Cranelift AOT (`vyak-codegen-cranelift`), LLVM IR (`vyak-codegen-llvm`), and pure-Rust `wasm32-wasip1` WASI Preview 1 emitter + bytecode validator + in-process capability/fuel/memory-bounded WASI VM (`--backend all`).
4. **Post-Quantum Cryptography, `@secret` Isolation & `.vktr` Replay**:
   - Pure-Rust (`#![forbid(unsafe_code)]`) FIPS 202 `SHA3-256`/`SHA3-512`/`SHAKE256`, RFC 2104 `HMAC-SHA3-256`, RFC 8032 KAT-verified `Ed25519`, FIPS 205 `SLH-DSA-SHAKE-128f` hybrid signatures, `ML-KEM-512` (Fujisaki-Okamoto), Encrypt-then-MAC AEAD (`pqc_aead_*`), and `--release --sealed` control-flow-flattened `.vkb` packaging (~13–14 KB).
   - Fixed-point `@secret` taint analysis across rebindings, structs, `Vec`/`Map`/`Set`, loop back-edges, closures, channels, contracts, and `:karta` write-backs + Anti-DSE buffer scrubbing (`memory.fill` / volatile stores).
   - Structured deterministic concurrency (`scope`, `spawn`, `chan<T>`, `send`, `recv`, `join`) and tamper-evident `.vktr` time-travel replay (`vk record` / `vk replay`) with automatic secret redaction.

## Language Tour (`examples/pq_secure_chat`)

```vk
import "std/pqc";

sutra main() -> i64 {
    let kem: PqKeyPair = pq_kem_pair("alice-kem-seed":karana);
    let signer: PqKeyPair = pq_sign_pair("alice-sign-seed":karana);

    let bundle: str = pqc_kem_encaps(kem.pk:karana, "session-entropy":karana);
    let ss_sender: str = pqc_kem_ss(bundle:karana);
    let ss_receiver: str = pqc_kem_decaps(kem.sk:karana, pqc_kem_ct(bundle:karana):karana);

    let key: str = pqc_kdf(ss_sender:karana, "chat-v1":karana);
    let env: PqEnvelope = pq_seal_envelope(
        key:karana,
        "nonce-1":karana,
        "from=alice":karma,
        "hello quantum-safe vyak":karana,
        signer.sk:karana
    );

    let msg: Result<str, str> = pq_open_envelope(key:karana, "nonce-1":karana, signer.pk:karana, env:karana);
    println(result_unwrap_or(msg:karana, "auth failed":karma):karana);
    phala 0;
}
```

## Quick Start

Requires Rust (`rust-toolchain.toml` pins `1.88.0`).

```bash
# Build release runtime, CLI, and LSP server
cargo build --locked --release -p vyak-runtime -p vyak-cli -p vyak-lsp

# Run 3-way differential verification (VM vs Cranelift native vs WASI .wasm) + lockfile check
./target/release/vk verify examples/pq_secure_chat --locked --backend all --json
./target/release/vk verify examples/deterministic_api_service --backend all --json

# Record & deterministically replay an execution trace (.vktr)
./target/release/vk record security-challenge/artifacts/t5_trace_secret.vk -o trace.vktr --backend vm --json
./target/release/vk replay security-challenge/artifacts/t5_trace_secret.vk --trace trace.vktr --json

# Generate hybrid PQ signing keys, pack --release --sealed .vkb, sign, and verify
./target/release/vk keygen --pq -o release.key.json --pub-out release.pub.json --json
./target/release/vk pkg pack security-challenge/artifacts/t2_signed_program.vk --release --sealed -o app.sealed.vkb --json
./target/release/vk pkg sign app.sealed.vkb --key release.key.json -o app.signed.vkb --json
./target/release/vk pkg verify app.signed.vkb --pubkey release.pub.json --json
```

## Sustained Benchmarks & Performance Highlights

Across 8 cross-language benchmarks (`01_sieve` through `08_conc_pipeline`, verified SHA-256 stdout parity across all backends and languages):

- **Canonical JSON Throughput (`07_json_heavy`, 10k parses + lookups)**: Vyak Native `-O3` runs in **105.37 ms** (`18.15 ms` net compute), matching `cc -O3` (`102.33 ms`) and running **2.69x faster than Python 3**.
- **Large Memory Sieve (`06_sieve_large`, `N = 1,000,000`)**: Vyak Native `-O3` runs in **89.64 ms**, **4.01x faster than Python 3**.
- **Contract Elision (`04_contract_elision`, 50k iterations)**: MIR `-O3` inlining and guard elision delivers **1.46x VM speedup** (`107.70 ms` -> `73.72 ms`).
- **Deterministic Concurrency (`08_conc_pipeline`)**: Vyak Native `-O3` completes in **340.55 ms** (**3.03x faster than Python 3**).
- **Compact Sealed Packaging**: Portable `--release --sealed` `.vkb` bundles stay **~13.0–14.4 KB** (**~260x–370x smaller** than native ELFs).

See [docs/benchmarks/BENCHMARK_REPORT.md](docs/benchmarks/BENCHMARK_REPORT.md) and [benchmarks/run_benchmarks.py](benchmarks/run_benchmarks.py).

## Open Security Challenge

Vyak ships a reproducible Open Security Challenge kit covering `@secret` isolation, hybrid PQ signature forgery resistance, Wasm sandbox containment, 3-backend zero drift, and `.vktr` trace integrity/redaction:

- Threat Model: [security-challenge/THREAT_MODEL.md](security-challenge/THREAT_MODEL.md)
- Targets & Rules: [security-challenge/CHALLENGE_RULES.md](security-challenge/CHALLENGE_RULES.md)
- Automated Baseline Check: `python3 security-challenge/verify_challenges.py`

## Embedded Standard Library (`std`)

- `std/option`, `std/result`, `std/prelude`: Generic `Option<T>`, `Result<T, E>`, safe unwrapping
- `std/collections`: `Vec<T>`, `Map<K, V>`, `Set<T>` helpers
- `std/json`: Deterministic canonical serialization (`json_canonical`, `json_lookup`, `json_from_map`, `json_stringify`) with recursion depth cap (`MAX_JSON_DEPTH = 64`)
- `std/log`: Structured JSON logging (`log_info`, `log_warn`, `log_error`, `@cap(io, clock)` variants)
- `std/http`: `@cap(net)` HTTP client helpers
- `std/crypto`, `std/pqc`: `SHA3-256`, `SHA3-512`, `ct_eq`, `KDF`, `AEAD-AD`, `ML-KEM-512`, hybrid `Ed25519 + SLH-DSA-SHAKE-128f`

## AI-Agent Interfaces (`vk mcp`, `vk verify`, `vyak-lsp`)

- **MCP Server (`vk mcp`)**: JSON-RPC 2.0 over stdio exposing `vyak_schema`, `vyak_doc`, `vyak_explain`, `vyak_verify`, `vyak_lock`, `vyak_check`, `vyak_run`, `vyak_test`, `vyak_new`, `vyak_fmt`, and `vyak_build`.
- **Single-Shot Verification (`vk verify --json`)**: AST item inventory, MIR/escape summary, source SHA3-256 digest, `vk.lock` verification, attestation, and 2-way (`--backend both`) or 3-way (`--backend all`) differential results.
- **Language Server (`vk lsp`) & VS Code Extension**: Full `textDocument/definition`, `completion`, `hover`, `documentSymbol`, `formatting`, `didChange`, and live diagnostics ([editors/vscode-vyak/](editors/vscode-vyak/)).

See [AGENTS.md](AGENTS.md) for machine-readable agent workflows and workspace invariants.

## Workspace Architecture

| Crate | Purpose |
| --- | --- |
| `crates/vyak-span` | Source spans, depth-capped JSON parser, diagnostics + AI hints, RFC 8032 Ed25519 / FIPS 205 SLH-DSA / ML-KEM-512 / AEAD / `VYKB` / `VKTR` / TEE attestation |
| `crates/vyak-lexer` | `logos`-based lexer with Unicode XID support and Kāraka Vibhakti tags (`#![forbid(unsafe_code)]`) |
| `crates/vyak-parser` | Recursive-descent / Pratt parser, embedded `std/*` + `import` resolution, `vk fmt` (`#![forbid(unsafe_code)]`) |
| `crates/vyak-hir` | Strict type checker, generics monomorphization, refinement `where` types, `@anuvritti`, `pratyahara` bitmasks, Paribhasha dispatch (`#![forbid(unsafe_code)]`) |
| `crates/vyak-mir` | Closure desugaring, Karaka DAG, 6-tag borrow checker, `@secret` fixed-point verifier, MIR `-O2`/`-O3` optimizer, escape analysis (`#![forbid(unsafe_code)]`) |
| `crates/vyak-vm` | Register bytecode compiler, parallel Karaka DAG VM, deterministic scheduler, `.vktr` recorder/replay, REPL (`#![forbid(unsafe_code)]`) |
| `crates/vyak-runtime` | Deterministic `:adhikarana` bump arena runtime, C ABI (`libvyak_rt.a`), baton scheduler, volatile zeroization |
| `crates/vyak-codegen-cranelift` | Native Cranelift AOT backend, `-O0`–`-O3`, C-ABI linking, volatile secret scrubbing (`#![forbid(unsafe_code)]`) |
| `crates/vyak-codegen-llvm` | LLVM IR emitter, `wasm32-wasip1` emitter & structural validator, bounded WASI VM + Component Canonical ABI (`#![forbid(unsafe_code)]`) |
| `crates/vyak-cli` | `vk` toolchain CLI, package manager/merkle locks, `vk record`/`replay`, `vk bench`, `vk attest`, `vk mcp` (`#![forbid(unsafe_code)]`) |
| `crates/vyak-lsp` | Full Language Server Protocol server (`vk lsp`, `#![forbid(unsafe_code)]`) |
| `crates/vyak-tests` | Spec conformance, borrow-fail suite, 2/3-way differential suites, E2E & benchmarks (`#![forbid(unsafe_code)]`) |

## Verification & Documentation

- [SPEC.md](SPEC.md) — Normative `[RULE-ID|PHASE]` language & Karaka specification
- [docs/](docs/) — Architecture, Karaka borrow model, compiler backends, benchmark reports, and CLI reference
- [CONTRIBUTING.md](CONTRIBUTING.md) — Open-source contribution guide for developers and AI agents
- [SECURITY.md](SECURITY.md) — Cryptographic guarantees, `#![forbid(unsafe_code)]` boundary, and Open Security Challenge disclosure

```bash
cargo fmt --all -- --check
cargo build --locked --release -p vyak-runtime -p vyak-lsp -p vyak-cli
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked -p vyak-tests --all-targets --features differential -- -D warnings
PROPTEST_CASES=2000 cargo test --locked --workspace
cargo test --locked -p vyak-tests --test diff_backends --features differential
cargo test --locked --workspace --doc
python3 scripts/check_coverage.py --phase 7
python3 security-challenge/verify_challenges.py
```

## License & Community

Vyak is released under the [MIT License](LICENSE). Contributions are openly welcomed from individual developers, open-source maintainers, and autonomous coding agents everywhere.
