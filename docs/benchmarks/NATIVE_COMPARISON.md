# Paired native performance

Which changes reduce time to complete one invocation of a fixed program? Measure two compiler revisions on the same Linux machine, using the candidate's workload sources for every executable. Each sample starts a fresh process. The clock includes startup, program execution, output capture and shutdown. Build time and a separate peak-memory probe stay outside the samples.

## Reproduce the CI measurement

Use Linux, CPython 3.11 or newer, Rust 1.88.0, Clang, a C++20 compiler, pkg-config and JsonCpp development headers. Ubuntu CI installs `libjsoncpp-dev`, `pkg-config` and GNU `time`. The last dependency is optional locally. Keep both builds in their default, separate target directories. From a clean candidate checkout with the RC1 commit available, run the following commands.

```bash
set -eu
export CC=clang CXX=g++ LLVM_CLANG=clang
unset CARGO_TARGET_DIR
python3 -m unittest discover -s benchmarks -v
control=../vyak-rc1-control
git worktree add --detach "$control" 1d92de66112cc154de1fb982af0fe0be8fe6a854
for checkout in . "$control"; do
    (cd "$checkout" && cargo build --release --locked -p vyak-cli -p vyak-runtime)
done
python3 benchmarks/compare.py --baseline "$control" --seed 20270102 \
    --out-json ../vk-raw.json --summary ../vk-summary.md
```

Omit `--baseline` for a comparison with language references alone. Use `--blocks 1 --warmup 0` for a smoke run. For a second independent experiment, use another clean runner and a different seed. The [workflow](../../.github/workflows/native-performance.yml) uses seeds 20270102 and 712031 on separate Ubuntu jobs for code changes on `perf/**` branches. It retains JSON artifacts for 30 days. Check the actual processor and both revisions in each file before comparing results. Shared CI runners vary in CPU scheduling, power and cache state.

## What the numbers mean

- Each workload gets a preflight, five discarded warmup blocks and 30 measured blocks by default. Every block runs each executable once in seeded random order. All launches must match the [manifest](../../benchmarks/workloads.json), including an empty stderr and exact stdout bytes. A timeout, a missing reference or a wrong result fails the run.
- Each artifact includes compiler and runtime digests, source hashes, tool versions, host metadata, build arguments, binary sizes, build times, ordered block times in nanoseconds and a separate GNU time peak RSS observation in KiB where available. The RSS observation is a diagnostic. Repeat suspected regressions before drawing conclusions.
- Read `latency` for per-program median and median absolute deviation in milliseconds. The paired runner includes nearest-rank p95 from 100 samples onward. Short tasks can be dominated by launch costs. Keep the cold-start case separate.
- Read `ratios.llvm_O3.base_llvm_O3` in each case for the median of per-block candidate/control times. A ratio of 0.8 means 20% less time. At 30 or more blocks, the runner resamples entire block indices with replacement 10,000 times using the recorded case seed. The 2.5th and 97.5th percentiles of the resampled medians form the interval. Count an improvement only if both independent runs have an upper bound below 1 for that workload and configuration. Check repeat regressions above 5% before merging. Intervals are per comparison.
- The default Cranelift and LLVM labels use the candidate. `base_` labels use the pinned control and its own runtime. The MIR level is explicit for each build. Cranelift uses its speed setting for both optimized levels. LLVM passes the level to Clang. Rust uses `-C opt-level=3`, C and C++ use `-O3 -pthread`, and CPython uses `-I -B`. The suite does not disable Vyak's arithmetic, indexing or scheduling checks to match another implementation.

## Workload boundaries

The sieve uses one million plus one flags in its large variant. Vyak reserves a vector then pushes its flags. Rust and C++ initialize their vectors directly. JSON uses one canonicalization and two independent lookups on the canonical bytes, for three parses per iteration. All five implementations check the first canonical result and both values before relying on the length checksum. Libraries and supported grammars differ. The C and Rust parsers are fixture-specific. Only the C++ JSON program links JsonCpp.

The pipeline uses two workers, four bounded data channels of capacity 16 and 400 messages with 500 arithmetic rounds each. Vyak also uses a result channel and serializes runnable turns. The other implementations use their own threading runtimes. This measures end-to-end behavior under those policies. It cannot isolate scheduler throughput.

## Correctness and follow-up

The optimizer skips native loop ticks only for optimized whole programs without concurrency scopes or foreign declarations. It retains ticks in all helpers when any scope is present. For optimized signed 64-bit arithmetic, Cranelift uses overflow-reporting add, subtract and multiply instructions. Only an overflow calls the original checked helper with the evaluated operands. Direct signed division and remainder require a positive literal divisor, excluding zero and the minimum integer divided by −1. Other divisors keep their runtime checks. JSON parsing borrows unescaped text and writes canonical output directly into a destination buffer. Regression tests cover both tick decisions, task order, duplicate keys, escaping, malformed suffixes and exact field contents.

Use `vk bench` for VM, Wasm and Cranelift diagnostics. Its frontend and execution totals sum the measured iterations. Compilation is timed separately. Every warmup and measured exit and output is checked against the first VM run. The older Python runner also compares the CLI output digest with the language references. Its historical `net_compute_ms` field now retains the signed difference between process medians. Negative differences indicate measurement noise. Do not use this field to infer isolated compute speed.

When changing a fixture, independently verify its expected answer, update every implementation and refresh only the affected SHA-256 entries. Run the manifest tests and both paired jobs. Never compare a new fixture directly to rows from the [historical report](BENCHMARK_REPORT.md).
