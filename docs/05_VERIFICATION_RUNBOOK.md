# 05. Verification Runbook

## Gate Pipeline (`scripts/verify_gate.sh`)
Each phase `0, 1, 2, 3a, 3b, 4, 5, 6, 7` is verified in two modes:
- `bash scripts/verify_gate.sh <PHASE> builder`
- `bash scripts/verify_gate.sh <PHASE> verifier` (in a clean detached `git worktree` of `HEAD`)

## Automated Checks
1. `TODO.md` completeness audit (zero `[!]`, `[ ]`, `[~]` in phases `<= PHASE`).
2. Zero-stub grep (`todo!`, `unimplemented!`, `TODO`, `FIXME`) across `crates/`.
3. `cargo fmt --all -- --check`, `cargo build --workspace`, `PROPTEST_CASES=2000 cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`.
4. `scripts/check_coverage.py --phase <PHASE>` rule-ID traceability matrix (Phase 1+).
5. `scripts/check_seeded_bugs.sh <PHASE>` mutant fault injection (Phases `2`, `3a`, `3b`, `6`).
6. Independent oracle validation `$VYAK_ORACLE_FILE` (Phases `4`, `6`, `7`).
7. Differential backend provenance `backend_provenance.json` (Phases `6`, `7`).
8. Cross-platform GitHub Actions CI (`.github/workflows/ci.yml`) running format, clippy, `PROPTEST_CASES=2000` workspace tests, differential backend verification, and rule coverage on `ubuntu-latest`, `macos-latest`, and `windows-latest`.
