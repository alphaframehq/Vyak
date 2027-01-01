# Vyak development guide

These instructions apply to the entire Vyak Rust workspace. Preserve the observable behavior of a `.vk` program across the VM, Cranelift native, LLVM native and Wasm. Fix correctness before measuring speed.

For RC1, read [the handoff](AGENT_HANDOFF.md), [open risks](BLOCKERS.md), [design decisions and sources](docs/engineering/RC1_DECISIONS.md) and the relevant rows in [the regression plan](docs/engineering/regression-plan.csv). The plan describes work to verify. Only executed checks on the target revision count as evidence.

## Start each task

1. Work from the repository root. Run `git status --short --branch` and `git rev-parse HEAD`. Confirm the checkout has `Cargo.toml`, `crates/` and `SPEC.md`. Preserve unrelated edits.
2. Read the relevant rules in [SPEC.md](SPEC.md), the applicable decision in [docs/adr](docs/adr/) and any closer agent instructions. Follow [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).
3. Identify the affected behavior, its callers and one test that demonstrates the problem. Reproduce on the current revision before making a fix. Record the command, input, expected behavior and observation.
4. Use a focused working branch for changes. Keep reviews small. When parallel workers are available, split independent tasks by file ownership. Assign one editor to each shared file, especially the CLI, runtime and test registry. Integrate and retest together.
5. Follow the requested scope. Keep unrelated refactors, dependency upgrades, publishing and merges out of the change unless requested.

## Decide what to change

- Treat the specification and accepted ADRs as the contract. If they conflict with each other or leave a result undefined, write a minimal example, document the competing results and propose the rule alongside a test. Keep compatibility changes separate from optimizations.
- For each new language or runtime feature, explain the user problem, current Vyak behavior, source or precedent, alternative considered, cost, affected engines, negative test, acceptance threshold and rollback. Use an ADR for changes to ownership, scheduling, ABI, serialized formats or other shared semantics. Mark a performance hypothesis unproven until measured.
- Start with a failing regression or record why reproduction is blocked. Test the nearest unaffected boundary as a control. When touching a shared path, check direct users, CLI and MCP output, diagnostics, examples, documentation, persisted formats and affected backends.
- Stop the affected change if it alters an unrelated diagnostic, loses a check, changes task order or needs an unresolved semantic choice. Keep the smallest reproducer and first differing output. Continue independent checks. Never change expected output solely to match a backend.

## Find the owning code

| Change | Start under `crates/` | Check downstream |
|---|---|---|
| Syntax, spans and diagnostics | `vyak-span`, `vyak-lexer`, `vyak-parser` | Formatter, error spans, Unicode, examples and editor grammar |
| Types, roles and ownership | `vyak-hir`, `vyak-mir` | Borrow failures, control-flow joins, contracts, escape analysis and optimizer |
| Executable behavior | `vyak-vm`, `vyak-codegen-cranelift`, `vyak-codegen-llvm`, `vyak-runtime` | All four engines, C ABI, traps, effects and replay |
| Builtins and standard library | `vyak-parser/src/stdlib.rs`, `vyak-span` | HIR signatures, MIR effects, VM, native runtime, LLVM and Wasm emitters |
| CLI, MCP and editor | `vyak-cli`, `vyak-lsp` | JSON schema, error codes, help, MCP dispatch and `editors/vscode/` |
| Test and performance evidence | `vyak-tests`, `vyak-cli` | `scripts/`, `benchmarks/`, fixtures, reports and CI |

Search every caller before changing a public type, flag, builtin, diagnostic or file format. Update the affected contracts and tests in the same change. Follow the dependency rules in CONTRIBUTING.md. Keep new dependencies open source and compatible with the project license.

## Preserve these invariants

- Keep `#![forbid(unsafe_code)]` outside `crates/vyak-runtime`. Confine runtime unsafe operations to the arena allocator, host I/O and C ABI boundary. Retain `#![deny(clippy::undocumented_unsafe_blocks)]` and explain pointer validity, lifetime and synchronization in each `// SAFETY:` comment.
- Preserve all six Kāraka roles, move and borrow rules, effect ordering, checked arithmetic and deterministic first failure. Keep branch-dependent work in its original control flow. Integer overflow and integer division by zero must exit 101.
- Maintain `[RULE-ID|PHASE]` tags for specification changes. Give each changed rule a positive case and a rejection or boundary case. Keep diagnostic IDs stable. Reject unsupported behavior explicitly. Leave no placeholders or stub handlers.
- Preserve `@secret` redaction and explicit zeroization of temporary secret buffers and polynomials on every return path, including error paths in `vyak-span/src/pqc.rs` and `vyak-codegen-llvm/src/wasm32_kem.rs`. Use disposable test data. Keep credentials, private keys and sensitive traces out of logs, fixtures and commits.
- Respect workspace permissions and capability policy. Run executable fixtures in isolation. Check lockfiles before executing packages. Use `vk check` for static analysis. The `vk verify` command can execute code. Investigate mismatches before regenerating locks. Keep verification independent of the code producing the result.

## RC1 development order

The starting audit examined [PR #1 at 7fb3596](https://github.com/alphaframehq/Vyak/commit/7fb3596cc8043dc7e1dd72453b9a51317ef1f5b0). Recheck each finding on the current branch. The items below are proposed work. Use them in order when asked to advance RC1. For a narrower assignment, take only the relevant items.

1. **Restore verification.** Check the workflow and current test inventory. Use the pinned toolchain, run the matrix below and attach results tied to the tested SHA. Reject stale or incomplete evidence.
2. **Fix language semantics.** Start with short-circuit evaluation. Compare `vyak-vm/src/compiler.rs` and Cranelift against `vyak-codegen-llvm/src/llvm_ir.rs` and `wasm32.rs`. Then align integer widths, casts and first-failure diagnostics. Test constant-folded and runtime-fed inputs.
3. **Align scheduling.** At the audited revision, VM and Wasm used 16 ticks and native used 2,048. Start from [ADR-012](docs/adr/ADR-012-deterministic-concurrency-and-replay.md). Reconcile queue handling and resets on idle, yield, blocking and resume. Review shared arena lifetimes before allowing simultaneous task execution.
4. **Repair measurements and profile.** Validate every warmup and measured sample outside the timer. Profile channel waits and wakeups, repeated JSON parsing, vector initialization and loop ticks. Trial one optimization per comparison. Preserve bounds checks, observable order and replay.
5. **Prepare release evidence.** Reconcile package, CLI and documented versions. Verify the editor path, examples, build outputs and supported host list. Link fresh test and benchmark results. Report unsupported or untested targets explicitly.

### Regression cases to add or verify

These are 19 planned checks in addition to the existing fixture inventory. The lazy boolean and narrow-cast results below follow current VM behavior. Document the missing specification details with the tests before relying on them as language rules.

| Cases | Required behavior |
|---|---|
| BOOL-01 to BOOL-04 | With runtime `x = 0`, `x != 0 && (10 / x > 1)` returns false and `x == 0 \|\| (10 / x > 1)` returns true. A skipped operand has no effects. A taken operand executes once and preserves traps. |
| INT-01 to INT-04 | Check `4294967297 → i32 → i64 = 1`, i32 maximum plus one, signed minimum divided by −1 and unsigned high values. Compare in-range neighbors and overflow exits. |
| PANIC-01 | Fixture 08 must report division by zero first and exit 101. An equal exit code alone cannot establish the cause. |
| SCHED-01 to SCHED-04 | Compare event order at 15/16/17 and 2,047/2,048/2,049 ticks, peer transitions, data channel capacities 1/16/64 with `ch_done` fixed at 2 and deadlock. Repeat order-sensitive cases 100 times. Require the pipeline to produce 400 items and checksum 834968868. |
| JSON-01 and JSON-02 | Compare exact canonical bytes and field values, including distinct strings of equal length, nested Unicode, missing fields, duplicates and malformed input. |
| BENCH-01 and BENCH-02 | A later output or exit mismatch must fail the run. Median of 1–4 is 2.5. Under nearest-rank p95, the result for 1–20 is 19. |
| CI-01 and CI-02 | Reject missing, duplicate, skipped or stale results. A mutation counts as detected only when the intended test fails after a successful build and a passing clean control. |

## Build and verify

Use the version and components in [rust-toolchain.toml](rust-toolchain.toml). The RC1 pin is Rust 1.88.0 with rustfmt and Clippy. Use Python 3 and a host C linker. LLVM native needs Clang or `llc` plus `cc`. Run the following Bash blocks from the checkout root. Use isolated build directories for concurrent builds.

### Workspace checks

Build the debug runtime before native tests. Check any existing `VYAK_RT_LIB` override for stale binaries. Run focused tests during development and the following checks before handing off a change.

```bash
set -euo pipefail
rustc --version
cargo --version
cargo fmt --all -- --check
cargo build --locked -p vyak-runtime
cargo check --locked --workspace --all-targets
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked -p vyak-tests --all-targets --features differential -- -D warnings
PROPTEST_CASES=2000 cargo test --locked --workspace
cargo test --locked -p vyak-tests --test diff_backends --features differential
cargo test --locked --workspace --doc
python3 scripts/check_coverage.py --phase 7
cargo build --locked --release --workspace
```

The differential test requires its feature flag. The coverage script counts rule references. Confirm the corresponding assertions execute separately. Treat missing tools as blocked checks, continue independent work and report the exact failure.

### CLI and agent checks

Use a subshell to keep the release archive out of later debug builds. These commands assume a Unix host and the default Cargo layout or a configured `CARGO_TARGET_DIR`. Adapt the binary and archive names for Windows.

```bash
(
  set -euo pipefail
  release="${CARGO_TARGET_DIR:-target}/release"
  vk="$release/vk"
  export VYAK_RT_LIB="$release/libvyak_rt.a"
  test -x "$vk"
  test -f "$VYAK_RT_LIB"
  "$vk" schema --json
  "$vk" explain E_KR02_USE_AFTER_MOVE --json
  "$vk" check examples/deterministic_api_service --dump-mir
  "$vk" verify examples/deterministic_api_service --locked --backend all --json
  "$vk" test examples/deterministic_api_service/tests --locked --backend all --json
  "$vk" verify examples/pq_secure_chat --locked --backend all --json
)
```

Use `vk mcp` over stdio when testing agent workflows. Exercise `initialize`, `tools/list` and `tools/call`. Keep `vyak_schema`, `vyak_explain`, `vyak_check`, `vyak_verify` and `vyak_test` consistent with their CLI equivalents. Distinguish static checks from commands that execute programs or write files.

### Four-backend comparison

At RC1, `--backend all` selects VM, Cranelift and Wasm. Invoke `llvm` separately. After building the release workspace, run this smoke check for one successful fixture across 12 combinations.

```bash
(
  set -euo pipefail
  release="${CARGO_TARGET_DIR:-target}/release"
  export VYAK_RT_LIB="$release/libvyak_rt.a"
  test -x "$release/vk"
  test -f "$VYAK_RT_LIB"
  fixture=crates/vyak-tests/fixtures/conformance/01_arith_and_loops.vk
  work=$(mktemp -d)
  trap 'rm -rf -- "$work"' EXIT
  printf '30\n' > "$work/expected"
  for backend in vm native wasm llvm; do
    for level in 0 2 3; do
      printf 'Checking %s O%s\n' "$backend" "$level"
      "$release/vk" run "$fixture" --backend "$backend" --opt-level "$level" > "$work/actual"
      cmp "$work/expected" "$work/actual"
    done
  done
)
```

For full verification, discover every fixture in `crates/vyak-tests/fixtures/conformance/`. Use `crates/vyak-tests/tests/conformance.rs` for expected exit, stdout and error text. Add assertions for the first error and observable effects. Use `vk run` for expected traps and capture nonzero status explicitly. Include intentional failures. Avoid running file-writing fixtures concurrently in a shared temporary directory. At the audited revision, 19 fixtures × 4 engines × 3 optimization levels give 228 results per host before new cases. Recompute the count when fixtures change.

## Performance and release handoff

- Use [the benchmark harness](benchmarks/run_benchmarks.py) for Vyak, Python, Rust and C. Add a separate, equivalent C++20 implementation before making C++ comparisons. Record unavailable comparisons. Keep output checks separate from performance data.
- Measure the same inputs, algorithms, parser work, worker counts and CPU settings on each host. Separate cold start, steady-state throughput, build time and peak memory. Randomize run order and retain raw samples. For RC1 comparisons, start with 5 warmups and 30 measured blocks. Collect at least 100 samples for p95.
- Report before and after medians, p95 when sampled, variability, host, flags and revision. Investigate repeatable latency or memory regressions above 5%. Limit speed claims to measured workloads and hosts.
- For formal phase sign-off, follow the [verification runbook](docs/05_VERIFICATION_RUNBOOK.md). Phase 7 verifier mode requires independent `VYAK_ORACLE_FILE` evidence for the exact committed HEAD. Run `bash scripts/verify_gate.sh 7 builder` and then, in the independent verifier session with the oracle configured, `bash scripts/verify_gate.sh 7 verifier`. These scripts write artifacts and can update progress records. Use a clean worktree. Keep generated evidence distinct from previous sign-offs.
- Review `git diff --check`, `git diff`, `git diff --cached` and `git status --short`. Hand off changed paths, tested SHA, exact commands and outcomes, remaining risks and the next concrete action. Distinguish local results from hosted CI.
