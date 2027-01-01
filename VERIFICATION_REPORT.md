# Vyak v0.1 Verification Report

## Host Environment
- Kernel / Arch (`uname -srm`): Linux 6.1.157-android14-11-g14047afecd8b-ab16012876 aarch64
- Platform Status:
  - `linux/aarch64`: VERIFIED
  - `linux/x86_64`: UNTESTED
  - `darwin/aarch64`: UNTESTED
  - `windows/x86_64`: UNTESTED

## Gate Verification History
- Phase 0: VERIFIED at commit `72432a59d3d63e4002a1680b2b29f7c1b32047b6` on `Linux 6.1.157-android14-11-g14047afecd8b-ab16012876 aarch64`
- Phase 1: VERIFIED at commit `ffbe8ff9dd995e088f5e5ee78ed6513aa1695bd5` on `Linux 6.1.157-android14-11-g14047afecd8b-ab16012876 aarch64`
- Phase 2: VERIFIED at commit `509de1e9a5ac2e7b4a5a01a4d8a30900b11ad0d5` on `Linux 6.1.157-android14-11-g14047afecd8b-ab16012876 aarch64`
- Phase 3a: VERIFIED at commit `c7ce534ac6c66f147afe594a7a0392c71c4c32e8` on `Linux 6.1.157-android14-11-g14047afecd8b-ab16012876 aarch64`
- Phase 3b: VERIFIED at commit `e3a15bff374e080151122cfa8f1246ac1ff0a17b` on `Linux 6.1.157-android14-11-g14047afecd8b-ab16012876 aarch64`
- Phase 4: VERIFIED at commit `631f3b548d7c4e4c0ae4265a91470bc603e21b1c` on `Linux 6.1.157-android14-11-g14047afecd8b-ab16012876 aarch64`
- Phase 5: VERIFIED at commit `58c426cc5930845e9f71987afe71a64be3be3cfc` on `Linux 6.1.157-android14-11-g14047afecd8b-ab16012876 aarch64`
- Phase 6: VERIFIED at commit `ba5f41995ab60c6568caed4bb3ab92f710df5649` on `Linux 6.1.157-android14-11-g14047afecd8b-ab16012876 aarch64`
- Phase 7: VERIFIED at commit `25e804c45765f546ffdad0e69cec02142bd719ca` on `Linux 6.1.157-android14-11-g14047afecd8b-ab16012876 aarch64`

## Vyak v0.2 Verification History
- Batch 1 (`std::json`, extended `std::fs`, `vk fmt`): VERIFIED at commit `dd0fcc5` (`cargo fmt`, `cargo test --workspace`, `cargo clippy -- -D warnings`, `diff_backends`, `check_coverage.py --phase 7`)
- Batch 2 (`vyak-lsp`, parallel Karaka DAG waves, `vk bench`): VERIFIED at commit `9d69e24` (`cargo fmt`, `cargo test --workspace`, `cargo clippy -- -D warnings`, `diff_backends`, `check_coverage.py --phase 7`)
- Batch 3 (`extern "C"` FFI, `vyak-codegen-llvm`, `wasm32-wasip1`): VERIFIED at commit `4ca517d` (`PROPTEST_CASES=2000 cargo test --workspace`, `diff_backends`, `cargo clippy -- -D warnings`, `check_coverage.py --phase 7`)

## Vyak v0.3 Verification History
- Language & WASI Completeness (`import`, `match` destructuring, mutable fields/indices, generics monomorphization, pure-WASM `std::json` & `std::fs`, GitHub Actions CI): VERIFIED at commit `ed37ad9` (`cargo fmt --check`, `cargo clippy -D warnings`, `PROPTEST_CASES=2000 cargo test --workspace`, `diff_backends`, `check_coverage.py --phase 7`)
- Toolchain, AI-Agent Verification & Post-Quantum Security (LSP `hover`/`definition`/`completion`/`codeAction`, `vk new`/`vk init`/`vk doc`/`vk explain`/`vk lock`/`vyak.toml` `[dependencies]`, `vk verify --locked` & `vk test --backend both` with `expect-stdout`, embedded `std/option`/`std/result`/`std/pqc` (`PqEnvelope`, `pq_seal_envelope`, `pq_open_envelope`)/`std/prelude`, `vk schema --json`, `vk mcp` (`vyak_doc`, `vyak_explain`, `vyak_lock`, full lifecycle), `vk verify --json` with AI hints, SHA3-256 + FORS attestation, generic `pratyahara<T>`, `vec_pop`/`vec_clear`/string/JSON/bytes/hex stdlib across VM/Cranelift/LLVM/pure-WASM, pure-WASM stateless FORS signatures `pqc_sign_*`, showcase `examples/pq_secure_chat`): VERIFIED (`090b313`)
- Production Hardening & Parity Audit (`Vec<f64>` Cranelift `VecGet` bitcast, checked arena/Vec capacity arithmetic & negative capacity rejection across runtime and VM, `vyak-span::pqc` secret intermediate zeroization & adversarial crypto boundary tests, pure-WASM reentrant `f64_to_str` + `validate_wasm32_module` structural/bytecode validator + `json_set` block-nesting fix, MCP `vyak_verify` `verify_sig` parity, `cmd_bench` cleanup): VERIFIED (`091be5c`)
- Full 4-Backend Builtin Parity (`wasm32-wasip1` pure-WASM ML-KEM-512 `pqc_kem_pk`/`pqc_kem_sk`/`pqc_kem_encaps`/`pqc_kem_ct`/`pqc_kem_ss`/`pqc_kem_decaps` in `wasm32_kem.rs`, zero remaining `E_WASM_UNSUPPORTED` builtins): VERIFIED (`47d1ba4`)
- Live In-Process WASI Execution & 3-Way Verification (`vyak-codegen-llvm::wasm_exec` pure-Rust WASM32+WASI Preview 1 VM, `vk run/verify/test` `--backend wasm|all`, fixed `emit_json_set_helper` `i64.and`, 22 `0x49->0x4f` bounds checks across `str_concat`/`vec_push`/`json_*`, closure `const` resolution, and negative `VecWithCapacity` trap; 3-way VM/native/WASM conformance): VERIFIED (`149d07a`)
- Open-Source Launch & Final 19/19 `[RT-03]` WASM Parity (`LICENSE` MIT, `README.md`, `AGENTS.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, `CHANGELOG.md`, GitHub templates, Cargo workspace license metadata, `wasm32.rs` signed checked `i64` arithmetic helpers so all 19/19 conformance fixtures pass 3-way VM/native/WASM with zero exclusions, updated `vk explain` catalog): VERIFIED on `main` (`cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo clippy -p vyak-tests --features differential -- -D warnings`, `PROPTEST_CASES=2000 cargo test --workspace`, `diff_backends`, `check_coverage.py --phase 7`)
