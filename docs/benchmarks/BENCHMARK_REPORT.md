# Vyak (`v1.0.0-rc1`) Cross-Language & Sustained Compute Benchmark Report

All measurements below were collected directly on the target host without simulation or estimation, using identical algorithms and SHA-256-verified deterministic stdout outputs across Vyak (`vyak-vm`, `wasm32-wasip1` WASI VM, Cranelift AOT `-O0`/`-O3`), Rust (`rustc -O`), C (`cc -O3 -pthread`), and Python 3.

## 1. Test Environment & Toolchains

- **OS / Kernel**: `Linux-6.1.157-android14-11-g14047afecd8b-ab16012876-aarch64-with-glibc2.29` (`aarch64`)
- **CPU / RAM**: 8 logical CPUs (`aarch64`), `11688328 kB` RAM
- **Vyak Toolchain**: `vk 0.1.0` built with `--locked --release` (`vyak-runtime` + `vyak-cli` + `vyak-lsp`)
- **Reference Compilers / Runtimes**:
  - Rust: `rustc 1.88.0 (6b00bc388 2025-06-23)` (`rustc -O`)
  - C: `cc (Ubuntu 9.4.0-1ubuntu1~20.04.2) 9.4.0` (`cc -O3 -pthread`)
  - Python: `Python 3.8.10`
  - Host LLVM CLI (`clang`/`llc`): `missing` (`E_LLVM_TOOLCHAIN_MISSING` handled; `--emit llvm-ir` tested for O3 attributes and volatile Anti-DSE)
- **Harness Configuration**:
  - Microkernels (`01_sieve`–`05_cold_start`): `15` measured iterations after `3` warmup runs.
  - Sustained workloads (`06_sieve_large`, `07_json_heavy`, `08_conc_pipeline`): `5` measured iterations after `1` warmup run.

## 2. Reproducibility Commands

```bash
export PATH="$HOME/.cargo/bin:/usr/local/cargo/bin:$PATH"
cargo build --locked --release -p vyak-runtime -p vyak-cli -p vyak-lsp
python3 benchmarks/run_benchmarks.py --vk-bin ./target/release/vk --bench-dir benchmarks --iters 15 --warmup 3 --sustained-iters 5 --sustained-warmup 1
```

## 3. In-Process Vyak Execution & `-O0` vs `-O3` Optimization

Per-iteration median (and p95) latency measured in-process via `vk bench`:

| Benchmark | Stdout SHA-256 (prefix) | Frontend (ms) | Wasm Compile (ms) | Native Link O3 (ms) | Vyak VM O0 med / p95 (ms) | Vyak VM O3 med / p95 (ms) | Vyak Wasm O0 med / p95 (ms) | Vyak Wasm O3 med / p95 (ms) |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `01_sieve` (`N=20k`) | `2a66013def64055d` | 51.51 | 0.56 | 4301.90 | 20.640 / 21.345 | 22.620 / 27.528 | 63.565 / 64.072 | 59.767 / 78.034 |
| `02_fib_rec` (`fib(26)`) | `0e7d18b0857a7cb9` | 147.45 | 0.47 | 3931.53 | 205.515 / 207.008 | 181.041 / 200.178 | 222.727 / 225.172 | 196.021 / 198.386 |
| `03_str_proc` (`400x UTF-8`) | `2414f10115bf8e7b` | 52.98 | 0.65 | 5040.00 | 7.150 / 7.196 | 7.192 / 7.724 | 41.659 / 42.268 | 42.370 / 51.175 |
| `04_contract_elision` (`50k`) | `f1f1b9a67d7fb995` | 34.20 | 1.05 | 3507.53 | 107.701 / 153.907 | **73.722** / 75.498 | 170.523 / 172.900 | **159.204** / 163.861 |
| `05_cold_start` (`baseline`) | `084c799cd551dd1d` | 19.93 | 0.37 | 2825.33 | 0.001 / 0.001 | 0.001 / 0.001 | 0.178 / 0.222 | 0.163 / 0.195 |
| `06_sieve_large` (`N=1M`) | `a695f8dfc266558a` | 19.36 | 0.48 | 3225.30 | 1543.340 / 1800.781 | **1477.691** / 1896.172 | 3145.483 / 3192.502 | 3240.418 / 3622.740 |
| `07_json_heavy` (`10k JSON`) | `27239c5da6f0b5d1` | 24.28 | 0.80 | 2902.30 | 122.348 / 122.569 | **105.434** / 106.684 | 158.412 / 199.187 | **151.295** / 152.710 |
| `08_conc_pipeline` (`400 msgs`) | `493b50b1f294f5ec` | 58.17 | 0.71 | 2995.34 | 103.213 / 103.455 | 108.273 / 194.283 | 292.102 / 294.319 | **262.742** / 286.189 |

- **MIR `-O3` impact**: On `04_contract_elision`, `@pure` helper inlining and dominating-fact `@requires`/`@ensures` guard elision reduces Vyak VM median time from `107.701 ms` to `73.722 ms` (**1.46x faster**), and on `07_json_heavy` speeds up VM execution from `122.348 ms` to `105.434 ms` (**1.16x faster**).
- **Zero-drift verification**: Every run verified `parity_ok: true` across Vyak VM, Cranelift native, and `wasm32-wasip1`.

## 4. End-to-End Standalone Process Comparison (Wall & Net Compute Time)

Subprocess wall-clock time (`median_ms` / `p95_ms`) and net compute time (`max(0, wall_median - cold_start_median)` relative to `05_cold_start`):

| Benchmark | Vyak Native O0 med / p95 (ms) | Vyak Native O3 med / p95 (ms) | Rust `-O` med / p95 (ms) | C (`cc -O3`) med / p95 (ms) | Python 3 med / p95 (ms) | Net Compute (Vk O3 / Rust / C / Py ms) | Vyak O3 vs Python 3 |
|---|---:|---:|---:|---:|---:|---|---|
| `01_sieve` | 40.739 / 122.624 | 64.424 / 169.020 | 33.000 / 64.583 | 64.092 / 172.655 | 164.746 / 241.103 | `0.00 / 0.00 / 0.00 / 19.68` | **2.56x faster** |
| `02_fib_rec` | 44.139 / 102.966 | 52.642 / 101.283 | 58.167 / 133.484 | 23.326 / 53.570 | 211.093 / 321.418 | `0.00 / 0.00 / 0.00 / 66.03` | **4.01x faster** |
| `03_str_proc` | 80.207 / 170.809 | 40.413 / 134.790 | 44.891 / 66.165 | 43.076 / 113.683 | 154.860 / 337.830 | `0.00 / 0.00 / 0.00 / 9.79` | **3.83x faster** |
| `04_contract_elision` | 68.964 / 179.601 | 54.721 / 80.568 | 37.687 / 50.939 | 30.099 / 88.230 | 139.692 / 213.010 | `0.00 / 0.00 / 0.00 / 0.00` | **2.55x faster** |
| `05_cold_start` | 32.627 / 100.121 | 87.220 / 139.335 | 73.668 / 172.337 | 76.751 / 138.437 | 145.067 / 325.802 | `0.00 / 0.00 / 0.00 / 0.00` | **1.66x faster** |
| `06_sieve_large` (`N=1M`) | 106.933 / 156.365 | 89.635 / 111.831 | 74.583 / 88.546 | 55.172 / 99.902 | 359.244 / 420.373 | `2.42 / 0.92 / 0.00 / 214.18` | **4.01x faster** |
| `07_json_heavy` (`10k`) | 162.544 / 260.760 | **105.372** / 167.497 | 89.027 / 98.295 | 102.327 / 111.887 | 283.940 / 341.556 | **`18.15` / `15.36` / `25.58` / `138.87`** | **2.69x faster** |
| `08_conc_pipeline` | 642.744 / 694.269 | **340.550** / 741.283 | 143.832 / 184.136 | 124.544 / 131.233 | 1032.255 / 1779.963 | `253.33 / 70.16 / 47.79 / 887.19` | **3.03x faster** |

### Sustained Workload Analysis
- **`06_sieve_large` (`N = 1,000,000`, `78498` primes)**: Native `-O3` finishes in `89.64 ms` (`min 79.46 ms`), **4.01x faster than Python 3** (`359.24 ms`).
- **`07_json_heavy` (`10,000` canonical JSON parses + 2 key lookups)**: Vyak Native `-O3` (`105.37 ms` wall, `18.15 ms` net compute) matches `cc -O3` (`102.33 ms` wall, `25.58 ms` net) and approaches `rustc -O` (`89.03 ms` wall, `15.36 ms` net), while cutting `-O0` (`162.54 ms`) latency by **1.54x** and running **2.69x faster than Python 3** (`283.94 ms`).
- **`08_conc_pipeline` (4 tasks, bounded `cap=16` channels, `400` msgs x `500` rounds)**: Replacing per-16-iteration global mutex polling in `vyak_rt_sched_tick` with a thread-local quantum fast path (`SCHED_QUANTA = 2048`) eliminated >5s contention stalls and cut `-O3` wall time to `340.55 ms` (`min 215.73 ms`, **3.03x faster than Python 3**). Unlike Rust/C OS-thread parallelism, `vyak-runtime` serializes runnable turns via its deterministic baton scheduler for zero-race reproducibility across VM, Wasm, and native.
- **Startup floor note**: Container `fork+exec` cold start (`05_cold_start`) exhibits ~33–87 ms median (25–50 ms minimum) variance across native binaries, which explains why fast microkernels (`01`–`04`) cluster near the `05_cold_start` envelope while `06`–`08` separate compute cost.

## 5. Artifact & Binary Sizes (Bytes)

| Benchmark | `.vk` Source | Raw `.wasm` (`O3`) | `.vkb` (`O3`) | `.vkb` (`--release --sealed`) | Vyak Native ELF (`O3`) | Rust (`rustc -O`) ELF | C (`cc -O3`) ELF |
|---|---:|---:|---:|---:|---:|---:|---:|
| `01_sieve` | 877 | 20,907 | 13,309 | 13,319 | 5,357,824 | 3,736,296 | 9,352 |
| `02_fib_rec` | 208 | 20,654 | 13,149 | 13,083 | 5,349,648 | 3,736,296 | 9,296 |
| `03_str_proc` | 828 | 20,877 | 13,315 | 13,302 | 5,353,856 | 3,741,480 | 9,400 |
| `04_contract_elision` | 765 | 21,207 | 13,613 | 13,602 | 5,357,976 | 3,736,224 | 9,256 |
| `05_cold_start` | 61 | 20,588 | 13,060 | 12,968 | 5,349,608 | 3,735,936 | 9,240 |
| `06_sieve_large` | 879 | 20,907 | 13,309 | 13,319 | 5,353,704 | 3,736,312 | 9,360 |
| `07_json_heavy` | 963 | 21,681 | 14,179 | 14,302 | 5,354,152 | 3,758,896 | 14,048 |
| `08_conc_pipeline` | 2,885 | 21,684 | 14,205 | 14,433 | 5,353,952 | 3,864,832 | 14,048 |

- Portable `VYKB` v1 artifacts (including `--release --sealed` control-flow-flattened binaries) remain **~13.0–14.4 KB** (**~260x–370x smaller** than static Rust and Vyak native ELFs).
