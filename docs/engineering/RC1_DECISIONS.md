# Vyak RC1 audit and engineering decisions

**2 January 2027 · Release recommendation — hold.** This review targets [7fb3596](https://github.com/alphaframehq/Vyak/commit/7fb3596cc8043dc7e1dd72453b9a51317ef1f5b0) on [PR #1](https://github.com/alphaframehq/Vyak/pull/1). The highest risk is that changing engines changes which operation runs, which error comes first, or which task gets a turn. Establish a reproducible baseline before tuning.

[Development commands](../../AGENTS.md) · [Open risks](../../BLOCKERS.md) · [Proposed tests](regression-plan.csv) · [Next task](../../AGENT_HANDOFF.md)

The code observations below refer to the reviewed revision. The expected runtime differences still need execution. The proposed decisions guide implementation. [SPEC.md](../../SPEC.md) and accepted [ADRs](../adr/) remain authoritative. If a result is unspecified, document the compatibility decision and its counterexample with the test. External designs provide precedents only.

## What to adopt and what to defer

| Problem | Vyak today | Decision for RC1 | Boundary |
|---|---|---|---|
| Fast feedback | `vk check`, `explain`, `schema`, MCP and LSP exist. | Preserve a single diagnostic ID and source span across interfaces. Use [Cargo structured diagnostics](https://doc.rust-lang.org/cargo/reference/external-tools.html#json-messages) as a model for machine-readable events. | Avoid another protocol. Test a valid file, a Unicode span, a missing input and a rejected move. Keep static analysis separate from program execution. |
| Predictable expressions | VM and Cranelift branch on boolean conditions. Both other emitters need review. | Follow the evaluation order of [Rust lazy operators](https://doc.rust-lang.org/reference/expressions/operator-expr.html#lazy-boolean-operators) and [built-in C++ conjunction](https://eel.is/c++draft/expr.log.and). | Retain Vyak's boolean result. [Python operand-returning logic](https://docs.python.org/3/reference/expressions.html#boolean-operations) would require a new typing rule. |
| Ownership | Six Kāraka roles and a borrow checker exist. [HIR](../../crates/vyak-hir/src/lib.rs) treats `Chan` as copyable while KR-02 lists scalar copies. | Clarify handle sharing separately from transfer of a move-only payload. Test two valid handles and rejection after sending a moved value. | Preserve the Kāraka model. Defer new lifetime syntax and changes to the ownership ABI. |
| Native execution | [LLVM executable generation](../../crates/vyak-codegen-llvm/src/lib.rs) exists alongside Cranelift. LLVM is missing from the default comparison. | Measure both compilers and their generated code at equal input size and optimization level. | Defer a new JIT, backend and target-specific SIMD until a profile identifies a bottleneck and a portable control exists. |
| Deterministic concurrency | Scoped tasks, bounded queues and VM/Wasm recording exist. Native scheduling differs. | Keep the FIFO policy. Measure waits, dispatches and wakeups. | General work stealing and simultaneous arena mutation require a separate ownership design and replay decision. |
| Cross-language speed | The repository harness has Vyak, Python, Rust and C. C++ timing is missing. | Add an independently checked C++20 implementation and a reproducible workload manifest. | Treat every ranking as unproven until the comparison below passes. |

## 1. Establish the baseline

**P0-1 · Verification owner · CI-01, CI-02, PANIC-01**

The [runbook](../05_VERIFICATION_RUNBOOK.md) describes an Actions workflow omitted from PR #1. The [old sign-off](../../artifacts/gate-7/verifier_signoff.md) cites `25e804c` and the [saved run](../../artifacts/gate-7/backend_provenance.json) lists 9 fixtures. [verify_gate.sh](../../scripts/verify_gate.sh) accepts a nonempty fixture list with zero reported mismatches. The [coverage script](../../scripts/check_coverage.py) locates tags. All 24 references were found during review. Neither check proves that every assertion ran.

1. Restore the documented workflow in a dedicated change. Pin Rust 1.88.0, the C linker and the LLVM toolchain. Capture tool versions and host details. Run the [workspace checks](../../AGENTS.md#workspace-checks) on each supported host. Keep logs for failed jobs.
2. Compare the discovered `crates/vyak-tests/fixtures/conformance/*.vk` set with the expectations in [conformance.rs](../../crates/vyak-tests/tests/conformance.rs). Reject missing expectations and stale entries with no file. Extend [diff_backends.rs](../../crates/vyak-tests/tests/diff_backends.rs) beyond exit and stdout. Test `vm`, `native`, `wasm` and `llvm` explicitly at 0, 2 and 3. The [CLI](../../crates/vyak-cli/src/lib.rs) expands `all` to the first three. Leave its existing behavior stable.
3. For each case record revision, host, tool versions, fixture path and content digest, engine, requested level, actual code path, exit, stdout bytes, first diagnostic cause and effect order. Capture native output before lossy UTF-8 conversion for byte-level assertions. The original 19 × 4 × 3 gives **228 required results per host**. These are distinct from the 19 proposed rows in the CSV. Enforce exact set equality and uniqueness. Reject stale, skipped or unsupported combinations for a full-parity claim. Isolate fixture 10 because it writes an absolute path under `/tmp`.
4. Start with the [12-run smoke check](../../AGENTS.md#four-backend-comparison). Then check fixture 08 below from the repository root after the release build. This probes the first nonblank stderr line. If an engine adds a banner, retain the raw log and explicitly classify its diagnostic format. Never accept a later matching substring as the first cause.

```bash
(
  set -euo pipefail
  release="${CARGO_TARGET_DIR:-target}/release"
  export VYAK_RT_LIB="$release/libvyak_rt.a"
  test -x "$release/vk"
  test -f "$VYAK_RT_LIB"
  fixture=crates/vyak-tests/fixtures/conformance/08_deterministic_panic_order.vk
  work=$(mktemp -d)
  trap 'rm -rf -- "$work"' EXIT
  for engine in vm native wasm llvm; do
    for opt in 0 2 3; do
      rc=0
      "$release/vk" run "$fixture" --backend "$engine" --opt-level "$opt" >"$work/out" 2>"$work/err" || rc=$?
      first=$(awk 'NF {print; exit}' "$work/err")
      printf '%s O%s exit=%s first=%s\n' "$engine" "$opt" "$rc" "$first"
      if [[ $rc != 101 || -s "$work/out" || $first != *"division by zero"* || $first == *"overflow"* ]]; then
        cat "$work/err" >&2
        exit 1
      fi
    done
  done
)
```

**Stop conditions.** Wrong first cause, unexpected output, timeouts, missing tools or an incomplete matrix block sign-off. Report the first failing tuple even when the entire matrix cannot run. In [check_seeded_bugs.sh](../../scripts/check_seeded_bugs.sh), require a passing clean control, a successful mutant build and failure of the intended assertion. Treat unrelated failures as invalid runs. Use isolated logs per mutant. Test both negative controls before trusting a new gate.

## 2. Fix language behavior

### P0-2 · Compiler owner · BOOL-01 through BOOL-04

**Evidence.** Compare the [VM compiler](../../crates/vyak-vm/src/compiler.rs) and [Cranelift](../../crates/vyak-codegen-cranelift/src/lib.rs) with the binary-expression arms in [LLVM IR](../../crates/vyak-codegen-llvm/src/llvm_ir.rs) and [Wasm](../../crates/vyak-codegen-llvm/src/wasm32.rs). The latter paths emit both operands before combining them. [MIR optimization](../../crates/vyak-mir/src/opt.rs) may hide the problem when inputs are constants.

**Decision.** Evaluate the left side once. Branch to the right side only when needed. Use a merge value in LLVM and a typed conditional in Wasm. Inspect earlier lowering for extracted right-side calls. A [select instruction](https://llvm.org/docs/LangRef.html#select-instruction) can choose between computed values but cannot undo an effect. Prefer local emitter changes unless the effect already ran during shared lowering. Preserve spans and DG-04 order.

**Acceptance.** With runtime zero, `x != 0 && (10 / x > 1)` yields false and `x == 0 || (10 / x > 1)` yields true. Use a second input that takes the branch and a counter or output marker to prove exactly-once execution. Force a taken divide by zero separately. Stop on any skipped-side effect, dropped trap, duplicate evaluation or level-specific change.

### P0-3 · Compiler owner · INT-01 through INT-04 and PANIC-01

**Evidence.** Compare [VM arithmetic and casts](../../crates/vyak-vm/src/vm.rs), Cranelift and the MIR folder with the LLVM and Wasm emitters above. The reviewed LLVM and Wasm integer-to-integer paths can pass values through, and i32 operations can use wider helpers. TY-01 requires explicit casts. RT-03 requires checked arithmetic. The specification needs an exact narrowing rule.

**Decision.** Document a source width, destination width and signedness table. Test the current VM's low-bit narrowing against the [Rust cast model](https://doc.rust-lang.org/reference/expressions/operator-expr.html#numeric-cast). Extend according to source signedness when widening. Check overflow at the declared operation width. [LLVM overflow intrinsics](https://llvm.org/docs/LangRef.html#arithmetic-with-overflow-intrinsics) are one implementation option. Branch to the established trap path on failure. Follow the [shared primitives](../../crates/vyak-span/src/primitives.rs). Guard zero divisors and the signed minimum with divisor −1 before division or remainder. Keep [ADR-011](../adr/ADR-011-mir-optimizer-and-anti-dse.md) in force.

**Acceptance.** Compare runtime data against folded expressions at each level. Include `4294967297 → i32 → i64 = 1`, negative extension, maximum plus one, minimum minus one, unsigned high-bit comparison and valid neighbors. Stop if a check disappears, an invalid value silently wraps, the first cause changes, or unsupported operations succeed with a fabricated result.

## 3. Reconcile scheduling before optimizing it

**P0-4 · Runtime owner · SCHED-01 through SCHED-04**

[ADR-012](../adr/ADR-012-deterministic-concurrency-and-replay.md), the [VM](../../crates/vyak-vm/src/vm.rs) and [Wasm executor](../../crates/vyak-codegen-llvm/src/wasm_exec.rs) use a 16-tick turn. The [native runtime](../../crates/vyak-runtime/src/lib.rs) uses 2,048. Its thread-local counter can decrement before inspecting the ready queue. VM and Wasm reset without runnable peers. A shared constant alone leaves that discrepancy.

1. Define a transition table for a tick with and without a ready peer, yield, block, resume, join, scope exit and deadlock. Start from 16 ticks and FIFO. Specify who owns the remaining budget and exactly when it resets. Version any intentional change with a replay compatibility case.
2. Compare ordered milestones around 15/16/17 and 2,047/2,048/2,049 ticks. Capture normalized source task, destination task and reason. Use logical spawn order for IDs. `vk record` supports VM and Wasm. Add test-only instrumentation for native paths. Avoid comparing instruction offsets or raw trace bytes across engines.
3. Repeat order-sensitive tests 100 times per supported configuration with a watchdog. In [pipeline 08](../../benchmarks/08_conc_pipeline.vk) vary only the four data queues through capacities 1, 16 and 64. Keep `ch_done` at 2 because the consumer sends both count and checksum before the parent finishes joining it. Require 400 messages and checksum 834968868. An intentionally blocked task set must emit `E_CONC03_DEADLOCK` and exit 101 before timeout.

**Trade-off and stop condition.** Smaller turns can increase handoffs. Measure lock waits, blocked time, context switches and wakeups per message. Experiment with waking the specific next task only after confirming the waiter mapping. A shared `notify_one` may wake the wrong task. Recheck the scheduling predicate on every wake per the [Rust condition variable contract](https://doc.rust-lang.org/std/sync/struct.Condvar.html#method.wait). Stop on a lost wakeup, changed event order, replay mismatch or loss of the arena's serialized access guarantee.

## 4. Make the timings comparable

**P1-1 · Tooling owner · BENCH-01 and BENCH-02**

| Observed limitation | Required change | Negative control |
|---|---|---|
| [CLI benchmarking](../../crates/vyak-cli/src/lib.rs) saves run zero for parity. It may be a warmup. | Check exit and output against independent expectations after timing each warmup and measured iteration. Record engine, case, sample index and phase. | Change only a later sample. Repeat with zero warmups and identical unexpected failures across engines. Reject every invalid run. |
| Both the CLI and [Python driver](../../benchmarks/run_benchmarks.py) choose the upper middle. The driver checks each subprocess but clips negative baseline differences to zero. | Use [median](https://docs.python.org/3/library/statistics.html#statistics.median) with the mean of two middle values. Define p95 as sorted element `ceil(0.95 × n)` counting from 1. Reject empty input. | Require 2.5 for 1–4 and p95 of 19 for 1–20. Check singleton, repeated and odd-sized inputs. |
| Frontend totals, single compiles, native process time and in-process timings represent different work. | Report frontend, emission, link, cold start, warm batch and peak RSS separately. Time repeated work directly with [setup outside the measured region](https://docs.python.org/3/library/timeit.html). | Never use a clipped subtraction as a kernel time. Investigate zero or sub-resolution durations by increasing batch size. |

### Reproduce the statistics problem

Run this diagnostic before fixing the harness. At the reviewed revision it prints 3 for the median and 20 for p95. After repair the results should be 2.5 and 19. Convert these checks to assertions in both implementations.

```bash
python3 - <<'PYTHON'
import runpy
stats = runpy.run_path("benchmarks/run_benchmarks.py")["stats_ms"]
print(stats([1, 2, 3, 4])["median_ms"])
print(stats(list(range(1, 21)))["p95_ms"])
PYTHON
```

### Comparison protocol for Python, Rust and C++

These are proposed measurement criteria. They become evidence only when run.

1. Start with all eight `benchmarks/` cases. Register input digests, output bytes, expected exit, workload sizes, independent validation, total operations, worker counts, queue sizes and library versions. Add C++20 as its own reference. Keep the C series separate. Audit work equivalence before timing each case.
2. On a dedicated host, compare Vyak Cranelift and LLVM at O2/O3 with CPython 3, optimized Rust and C++20. Record exact versions, compile and link flags, CPU target, OS, power mode, core affinity and memory. Retain VM and Wasm results as separate series. Repeat on x86-64 and ARM64 before describing cross-platform behavior. Report unavailable targets.
3. Predeclare the metric and input. For warm measurements use at least 5 warmups then 30 paired blocks per comparison. Launch a fresh process for each cold sample. Keep compilation outside both timers. Shuffle execution order within each block and save the seed, following the rationale for [random interleaving](https://github.com/google/benchmark/blob/main/docs/user_guide.md). Keep every raw sample and report dispersion. Use at least 100 measured observations per series before publishing p95.
4. For latency, compute Vyak time divided by reference time within each block. Report the median ratio and a paired 95% interval by resampling whole blocks with replacement, using 10,000 draws and a recorded seed. Report the 2.5th and 97.5th percentiles of bootstrap medians. Require the upper bound below 1 in two independent runs for a win on that named workload and host. A tie or inconclusive interval stays inconclusive. Do not generalize a single win to the language.
5. Reject invalid outputs, mismatched algorithms, changed safety checks and silently omitted competitors. Investigate reproducible latency or peak RSS regressions above 5% against the same Vyak baseline. Keep each optimization independently reversible.

## 5. Choose the first performance experiments

[Historical ARM64 wall times](../benchmarks/BENCHMARK_REPORT.md) prioritize profiling. These are earlier process medians in milliseconds. The gap is `100 × (1 − Rust / Vyak)`, the reduction required to equal the reported Rust time. None is a forecast. The report has no C++ times.

| Workload | Vyak O3 | Rust | Python | Gap to Rust |
|---|---:|---:|---:|---:|
| Pipeline | 340.550 | 143.832 | 1032.255 | 57.8% |
| Large sieve | 89.635 | 74.583 | 359.244 | 16.8% |
| JSON | 105.372 | 89.027 | 283.940 | 15.5% |

**Pipeline first.** Profile the runtime functions `vyak_rt_sched_tick` and `sched_schedule_next`, thread creation, queue waits and wakeups. Separate the cost of deterministic serialization from the worker computation. Keep the reference setup at two workers with 200 items each and 500 rounds. Label any parallel-throughput experiment separately. Require every scheduling control above before retaining a change.

**Sieve.** [The large sieve](../../benchmarks/06_sieve_large.vk) reserves capacity then appends 1,000,001 flags. As in [Rust's vector API](https://doc.rust-lang.org/std/vec/struct.Vec.html#method.with_capacity), reservation and initialization are distinct operations. Measure allocations, append calls and loop ticks. Trial a checked bulk fill. Independently test eliminating redundant ticks only on proven single-task paths. Reject a change that weakens bounds, overflow or scheduling guarantees. Require 78,498 primes and checksum 202021707. Include zero-length and small vectors.

**JSON · JSON-01 and JSON-02.** [Vyak](../../benchmarks/07_json_heavy.vk) canonicalizes and performs two lookups via [stdlib](../../crates/vyak-parser/src/stdlib.rs) and [JSON helpers](../../crates/vyak-span/src/json.rs), implying three parses per iteration. [Python](../../benchmarks/07_json_heavy.py) parses twice. Use a matched three-parse baseline for all implementations, with two independent lookups on the canonical bytes. Separately measure one parse, canonical serialization and two field reads on the same parsed value in each language. Measure allocations, bytes and parses per record. Preserve the old API and corpus for comparison.

- Compare canonical UTF-8 bytes and field values independently of the printed totals. Replacing `karana` with `abcdef` and `99` with `88` leaves both aggregate outputs at 940000 and 921055277. Include escaped Unicode and malformed input.
- For `{"k":1,"k":2}` the source suggests raw lookup returns `1`, while canonicalization yields `{"k":2}` and subsequent lookup returns `2`. Test both paths, including lookup after canonicalization. [RFC 8259 section 4](https://www.rfc-editor.org/rfc/rfc8259#section-4) describes interoperability problems with duplicate names. [Python defaults](https://docs.python.org/3/library/json.html#repeated-names-within-an-object) cannot serve as the sole oracle. Preserve the difference between a missing `json_get` value and a `json_lookup` error. Stop if the new representation silently changes either behavior.

## 6. Release decision

**P1-2 · Release owner.** Reconcile the RC1 label in [README](../../README.md), [workspace version](../../Cargo.toml), the hardcoded `vk 0.1.0` and [extension manifest](../../editors/vscode/package.json). Keep language and tool versions distinct where intended. Derive the CLI version from package metadata, verify `vk --version` from a clean bundle, fix the editor link to `editors/vscode/` and run both packaged examples with their locks. Test channel-handle sharing and moved-payload rejection against the documented rule.

**Exit criteria.** Attach the exact SHA, host matrix, failing and passing cases, independent oracle and explicit exclusions. Run the builder and independent verifier from [AGENTS.md](../../AGENTS.md#performance-and-release-handoff). Repeat the checks if the candidate changes. Keep historical reports intact and leave the release on hold for unresolved P0 findings. Withdraw any unsupported performance claim independently of the release decision.
