## Summary

<!-- Describe what this pull request changes and why it benefits Vyak developers and/or AI-agent workflows. -->

## Related Rules / Components

- [ ] Compiler Frontend (`vyak-span`, `vyak-lexer`, `vyak-parser`, `vyak-hir`, `vyak-mir`)
- [ ] Backends & Runtime (`vyak-vm`, `vyak-runtime`, `vyak-codegen-cranelift`, `vyak-codegen-llvm`)
- [ ] Tooling & Agent Interfaces (`vyak-cli`, `vk mcp`, `vyak-lsp`, `docs/`, `examples/`)
- [ ] Differential / Conformance Tests (`vyak-tests`)

## Verification Checklist

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo clippy -p vyak-tests --all-targets --features differential -- -D warnings`
- [ ] `PROPTEST_CASES=2000 cargo test --workspace`
- [ ] `cargo test -p vyak-tests --test diff_backends --features differential`
- [ ] `python3 scripts/check_coverage.py --phase 7`
- [ ] Preserved `#![forbid(unsafe_code)]` outside `crates/vyak-runtime` and included zero closed/vendor dependencies or attributions
