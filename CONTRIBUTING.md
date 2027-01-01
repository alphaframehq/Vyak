# Contributing to Vyak

Thank you for helping build **Vyak**! This project is open-source under the [MIT License](LICENSE) and welcomes contributions from the broader developer community as well as automated AI coding agents.

## Ways to Contribute

- **Compiler & Language**: Lexer/parser diagnostics, HIR type checking, Paribhasha dispatch, Karaka borrow/escape analysis, and MIR passes.
- **Backends & Runtime**: VM optimizations, Cranelift native lowering, LLVM IR coverage, `wasm32-wasip1` parity, and `vyak-runtime` determinism.
- **Developer & Agent Tooling**: `vk` CLI ergonomics, `vk mcp` tools, `vyak-lsp` capabilities, and documentation/examples.
- **Verification & Cryptography**: Differential conformance fixtures, proptest properties, fuzzing/negative tests, and post-quantum test vectors.

## Development Workflow

1. Fork and clone the repository.
2. Ensure Rust `1.88.0` (`rust-toolchain.toml`) is active.
3. Read [AGENTS.md](AGENTS.md) and [SPEC.md](SPEC.md) for architectural and safety rules (`#![forbid(unsafe_code)]` outside `crates/vyak-runtime`).
4. Implement your change cleanly with unit, conformance, or differential tests.
5. Run all required checks locally before opening a pull request:
   ```bash
   cargo fmt --all -- --check
   cargo build -p vyak-runtime
   cargo clippy --workspace --all-targets -- -D warnings
   cargo clippy -p vyak-tests --all-targets --features differential -- -D warnings
   PROPTEST_CASES=2000 cargo test --workspace
   cargo test -p vyak-tests --test diff_backends --features differential
   python3 scripts/check_coverage.py --phase 7
   ```
6. Ensure `docs/` changes keep `scripts/generate_guide_pdf.py` clean if applicable, and verify `examples/pq_secure_chat` with `vk verify --locked --backend all --json`.

## Pull Request Guidelines

- Keep commits focused and well-scoped.
- Do not modify `crates/` to introduce `unsafe` outside `crates/vyak-runtime`.
- Never include proprietary vendor attributions or closed-source dependencies; all contributions are submitted under the repository's [MIT License](LICENSE).
- Follow our [Code of Conduct](CODE_OF_CONDUCT.md).
