#!/usr/bin/env python3
"""Reproducible cross-language benchmark harness for Vyak, Rust, C, and Python 3."""

import argparse
import hashlib
import json
import math
import os
import platform
import shutil
import statistics
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple


BENCH_NAMES = [
    "01_sieve",
    "02_fib_rec",
    "03_str_proc",
    "04_contract_elision",
    "05_cold_start",
    "06_sieve_large",
    "07_json_heavy",
    "08_conc_pipeline",
]

SUSTAINED_BENCHES = {"06_sieve_large", "07_json_heavy", "08_conc_pipeline"}


def run_cmd(cmd: List[str], env: Dict[str, str] = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        timeout=600,
        check=False,
    )


def stats_ms(samples: List[float]) -> Dict[str, float]:
    s = sorted(samples)
    if not s:
        raise ValueError("at least one timing sample is required")
    med = statistics.median(s)
    p95 = s[math.ceil(len(s) * 0.95) - 1]
    return {"median_ms": round(med, 4), "p95_ms": round(p95, 4), "min_ms": round(s[0], 4)}


def measure_proc(cmd: List[str], warmup: int, iters: int) -> Tuple[str, Dict[str, float]]:
    expected_out = None
    samples = []
    for i in range(warmup + iters):
        t0 = time.perf_counter()
        proc = subprocess.run(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60, check=False
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if proc.returncode != 0:
            raise RuntimeError(
                f"command {' '.join(cmd)} failed ({proc.returncode}): {proc.stderr}"
            )
        if expected_out is None:
            expected_out = proc.stdout
        elif proc.stdout != expected_out:
            raise RuntimeError(f"non-deterministic stdout on {' '.join(cmd)}")
        if i >= warmup:
            samples.append(elapsed_ms)
    return expected_out or "", stats_ms(samples)


def host_info() -> Dict[str, str]:
    cpu_model = platform.machine()
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.is_file():
        for line in cpuinfo.read_text(errors="replace").splitlines():
            if line.lower().startswith(("model name", "hardware", "cpu architecture")):
                cpu_model = line.split(":", 1)[1].strip()
                break
    mem_kb = "unknown"
    meminfo = Path("/proc/meminfo")
    if meminfo.is_file():
        for line in meminfo.read_text(errors="replace").splitlines():
            if line.startswith("MemTotal:"):
                mem_kb = line.split(":", 1)[1].strip()
                break
    return {
        "os": platform.platform(),
        "arch": platform.machine(),
        "cpus": str(os.cpu_count() or 1),
        "cpu_model": cpu_model,
        "mem_total": mem_kb,
    }


def tool_version(cmd: List[str]) -> str:
    try:
        res = run_cmd(cmd)
        out = (res.stdout or res.stderr).strip().splitlines()
        return out[0] if out else "unknown"
    except Exception:
        return "unavailable"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--vk-bin", default="./target/release/vk")
    parser.add_argument("--bench-dir", default="benchmarks")
    parser.add_argument("--iters", type=int, default=15)
    parser.add_argument("--warmup", type=int, default=3)
    parser.add_argument("--sustained-iters", type=int, default=5)
    parser.add_argument("--sustained-warmup", type=int, default=1)
    parser.add_argument("--out-json", default="")
    args = parser.parse_args()
    if min(args.iters, args.sustained_iters) < 1 or min(args.warmup, args.sustained_warmup) < 0:
        parser.error("iteration counts must be positive and warmup counts nonnegative")

    vk_bin = str(Path(args.vk_bin).resolve())
    bench_dir = Path(args.bench_dir).resolve()
    cc = os.environ.get("CC", "cc")
    cargo_dirs = [str(Path.home() / ".cargo" / "bin"), "/usr/local/cargo/bin"]
    cur_path = os.environ.get("PATH", "")
    os.environ["PATH"] = ":".join([d for d in cargo_dirs if Path(d).is_dir()] + ([cur_path] if cur_path else []))

    o0_data: Dict[str, Any] = {}
    o3_data: Dict[str, Any] = {}
    for name in BENCH_NAMES:
        vk_src = bench_dir / f"{name}.vk"
        iters = args.sustained_iters if name in SUSTAINED_BENCHES else args.iters
        warmup = args.sustained_warmup if name in SUSTAINED_BENCHES else args.warmup

        o0_res = run_cmd(
            [
                vk_bin,
                "bench",
                str(vk_src),
                "--iters",
                str(iters),
                "--warmup",
                str(warmup),
                "--opt-level",
                "0",
                "--json",
            ]
        )
        if o0_res.returncode != 0:
            raise RuntimeError(f"vk bench O0 failed on {name}: {o0_res.stderr}\n{o0_res.stdout}")
        o0_data[name] = json.loads(o0_res.stdout)["benchmarks"][0]

        o3_res = run_cmd(
            [
                vk_bin,
                "bench",
                str(vk_src),
                "--iters",
                str(iters),
                "--warmup",
                str(warmup),
                "--release",
                "--json",
            ]
        )
        if o3_res.returncode != 0:
            raise RuntimeError(f"vk bench O3 failed on {name}: {o3_res.stderr}\n{o3_res.stdout}")
        o3_data[name] = json.loads(o3_res.stdout)["benchmarks"][0]

        for level, row in [(0, o0_data[name]), (3, o3_data[name])]:
            if row.get("parity_ok") is not True or row.get("exit_code") != 0:
                raise RuntimeError(f"vk bench O{level} failed parity or exit check on {name}")

    results: List[Dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="vyak_cross_bench_") as tmp_str:
        tmp = Path(tmp_str)
        for name in BENCH_NAMES:
            vk_src = bench_dir / f"{name}.vk"
            rs_src = bench_dir / f"{name}.rs"
            c_src = bench_dir / f"{name}.c"
            py_src = bench_dir / f"{name}.py"
            iters = args.sustained_iters if name in SUSTAINED_BENCHES else args.iters
            warmup = args.sustained_warmup if name in SUSTAINED_BENCHES else args.warmup

            vk_o0_bin = tmp / f"{name}_vk_o0"
            vk_o3_bin = tmp / f"{name}_vk_o3"
            vk_vkb_sealed = tmp / f"{name}.sealed.vkb"
            rs_bin = tmp / f"{name}_rs"
            c_bin = tmp / f"{name}_c"

            for cmd in [
                [vk_bin, "build", str(vk_src), "--opt-level", "0", "-o", str(vk_o0_bin)],
                [vk_bin, "build", str(vk_src), "--release", "-o", str(vk_o3_bin)],
                [
                    vk_bin,
                    "pkg",
                    "pack",
                    str(vk_src),
                    "--release",
                    "--sealed",
                    "-o",
                    str(vk_vkb_sealed),
                ],
                ["rustc", "-O", str(rs_src), "-o", str(rs_bin)],
                [cc, "-O3", "-pthread", str(c_src), "-o", str(c_bin)],
            ]:
                p = run_cmd(cmd)
                if p.returncode != 0:
                    raise RuntimeError(f"build failed {' '.join(cmd)}: {p.stderr}\n{p.stdout}")

            out_vk0, proc_vk0 = measure_proc([str(vk_o0_bin)], warmup, iters)
            out_vk3, proc_vk3 = measure_proc([str(vk_o3_bin)], warmup, iters)
            out_rs, proc_rs = measure_proc([str(rs_bin)], warmup, iters)
            out_c, proc_c = measure_proc([str(c_bin)], warmup, iters)
            out_py, proc_py = measure_proc(["python3", str(py_src)], warmup, iters)

            if not (out_vk0 == out_vk3 == out_rs == out_c == out_py):
                raise AssertionError(
                    f"Output mismatch for {name}: vk0={out_vk0!r} vk3={out_vk3!r} rs={out_rs!r} c={out_c!r} py={out_py!r}"
                )

            for level, row in [(0, o0_data[name]), (3, o3_data[name])]:
                if row["stdout_sha3_256"] != hashlib.sha3_256(out_vk3.encode("utf-8")).hexdigest():
                    raise AssertionError(f"vk bench O{level} stdout disagrees with process runs on {name}")

            results.append(
                {
                    "name": name,
                    "stdout_sha256": hashlib.sha256(out_vk3.encode("utf-8")).hexdigest()[:16],
                    "stdout_preview": out_vk3.strip().replace("\n", " | "),
                    "inproc_o0": o0_data[name],
                    "inproc_o3": o3_data[name],
                    "proc_vyak_o0": proc_vk0,
                    "proc_vyak_o3": proc_vk3,
                    "proc_rust_o3": proc_rs,
                    "proc_c_o3": proc_c,
                    "proc_python3": proc_py,
                    "sizes_bytes": {
                        "vk_src": vk_src.stat().st_size,
                        "wasm_o3": o3_data[name]["wasm_bytes"],
                        "vkb_o3": o3_data[name]["vkb_bytes"],
                        "vkb_sealed_o3": vk_vkb_sealed.stat().st_size,
                        "vk_native_o0": vk_o0_bin.stat().st_size,
                        "vk_native_o3": vk_o3_bin.stat().st_size,
                        "rust_o": rs_bin.stat().st_size,
                        "c_o3": c_bin.stat().st_size,
                    },
                    "iters_measured": iters,
                }
            )

    cold = next((r for r in results if r["name"] == "05_cold_start"), None)
    if cold is not None:
        for r in results:
            r["net_compute_ms"] = {
                k: round(r[k]["median_ms"] - cold[k]["median_ms"], 4)
                for k in (
                    "proc_vyak_o0",
                    "proc_vyak_o3",
                    "proc_rust_o3",
                    "proc_c_o3",
                    "proc_python3",
                )
            }

    report = {
        "host": host_info(),
        "toolchains": {
            "vk": tool_version([vk_bin, "--version"]),
            "rustc": tool_version(["rustc", "--version"]),
            "cc": tool_version([cc, "--version"]),
            "python3": tool_version(["python3", "--version"]),
            "clang": tool_version(["clang", "--version"]) if shutil.which("clang") else "missing",
        },
        "iters": args.iters,
        "warmup": args.warmup,
        "sustained_iters": args.sustained_iters,
        "sustained_warmup": args.sustained_warmup,
        "benchmarks": results,
    }
    rendered = json.dumps(report, indent=2)
    if args.out_json:
        Path(args.out_json).write_text(rendered + "\n")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
