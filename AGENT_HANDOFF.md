# RC1 engineering handoff

**Release recommendation — hold.** The [reviewed branch](https://github.com/alphaframehq/Vyak/pull/1) contains the compiler. The audit covers [7fb3596](https://github.com/alphaframehq/Vyak/commit/7fb3596cc8043dc7e1dd72453b9a51317ef1f5b0). Recheck the actual working revision before editing. This update changes guidance and test plans only.

## First development task

1. Read [AGENTS.md](AGENTS.md) and [the open blockers](BLOCKERS.md). Record the current branch and SHA. Start in a fresh checkout of the compiler branch with the toolchain from [rust-toolchain.toml](rust-toolchain.toml).
2. Run the workspace checks and the four-backend smoke block in AGENTS.md. Save each result, including missing tools. Fixture 01 should print one line containing `30` and exit 0.
3. Start in [diff_backends.rs](crates/vyak-tests/tests/diff_backends.rs) and [conformance.rs](crates/vyak-tests/tests/conformance.rs). Add a first-error assertion for fixture 08 and an explicit LLVM run. Preserve expected traps. Add a negative test for stale or incomplete evidence in [verify_gate.sh](scripts/verify_gate.sh).
4. Capture the existing matrix, including failures, before changing code generation. Then reproduce BOOL-01 through BOOL-04. Use [the decision record](docs/engineering/RC1_DECISIONS.md) for file ownership, trade-offs and stop conditions. Use [the CSV](docs/engineering/regression-plan.csv) to select tests. All rows start as proposed.
5. Hand off the tested SHA, host and tools, changed paths, commands, exact first discrepancy, evidence location and next unblocked case. Keep release sign-off pending while evidence is incomplete.

## Historical record

The previous handoff recorded Phases 0–6 as verified and Phase 7 as builder complete on Linux AArch64 with Rust 1.88.0. [Progress](PROGRESS.md) and [Gate 7 sign-off](artifacts/gate-7/verifier_signoff.md) describe earlier work. The recorded verification names `25e804c`. Keep it intact. Use the [runbook](docs/05_VERIFICATION_RUNBOOK.md) and independent oracle for a new candidate. See [ADR.md](ADR.md) for prior decisions.
