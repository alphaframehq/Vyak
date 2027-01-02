#!/usr/bin/env python3
"""Paired fresh-process measurements for the pinned Vyak workload suite."""

import argparse
import hashlib
import json
import math
import os
import platform
import random
import shlex
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from run_benchmarks import BENCH_NAMES, host_info

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
REFERENCES = ("rust", "cpp20", "c", "python")
ENGINES = ("cranelift", "llvm")
DRAWS = 10_000


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def workloads(directory):
    cases = json.loads((directory / "workloads.json").read_text(encoding="utf-8"))["cases"]
    if [case["name"] for case in cases] != BENCH_NAMES:
        raise ValueError("expected all eight workloads exactly once, in suite order")
    for case in cases:
        name = case["name"]
        sources = {name + ext for ext in (".vk", ".py", ".c", ".rs")} | {"reference.cpp"}
        if set(case["sha256"]) != sources or case["exit"] != 0 or not case["stdout"]:
            raise ValueError(f"{name}: incomplete workload definition")
        for file in sorted(sources):
            if digest(directory / file) != case["sha256"][file]:
                raise ValueError(f"{name}: source digest mismatch for {file}")
    return cases


def capture(*args):
    return subprocess.check_output(args, text=True, timeout=30).strip()


def toolchains():
    cc, cxx = os.getenv("CC", "cc"), os.getenv("CXX", "c++")
    clang = os.getenv("LLVM_CLANG", "clang")
    return {
        "rust": capture("rustc", "-Vv"),
        "cc": capture(cc, "--version"),
        "cxx": capture(cxx, "--version"),
        "llvm": capture(clang, "--version"),
        "jsoncpp": capture("pkg-config", "--modversion", "jsoncpp"),
        "python": sys.version,
    }


def compiler(root):
    release = root / "target" / "release"
    vk, rt = release / "vk", release / "libvyak_rt.a"
    return {
        "sha": capture("git", "-C", root, "rev-parse", "HEAD"),
        "dirty": bool(capture("git", "-C", root, "status", "--porcelain")),
        "vk": str(vk),
        "runtime": str(rt),
        "vk_sha256": digest(vk),
        "runtime_sha256": digest(rt),
    }


def build(case, tmp, compilers):
    name = case["name"]
    commands = {"python": [sys.executable, "-I", "-B", str(HERE / f"{name}.py")]}
    builds = {}

    def compile_one(label, args, runtime=None):
        exe = tmp / label
        cmd = [*args, "-o", str(exe)]
        env = os.environ.copy()
        if runtime:
            env["VYAK_RT_LIB"] = runtime
        start = time.perf_counter_ns()
        subprocess.run(cmd, env=env, check=True, timeout=120)
        elapsed = time.perf_counter_ns() - start
        builds[label] = {"argv": cmd, "elapsed_ns": elapsed, "bytes": exe.stat().st_size,
                         "sha256": digest(exe)}
        commands[label] = [str(exe)]

    for prefix, compiler_info in compilers.items():
        for engine in ENGINES:
            for level in ("2", "3"):
                compile_one(f"{prefix}{engine}_O{level}", [
                    compiler_info["vk"], "build", str(HERE / f"{name}.vk"),
                    "--backend", engine, "--opt-level", level,
                ], compiler_info["runtime"])

    compile_one("rust", ["rustc", "-C", "opt-level=3", str(HERE / f"{name}.rs")])
    compile_one("c", [os.getenv("CC", "cc"), "-O3", "-pthread", str(HERE / f"{name}.c")])
    number = int(name[:2])
    libs = shlex.split(capture("pkg-config", "--cflags", "--libs", "jsoncpp")) if number == 7 else []
    compile_one("cpp20", [os.getenv("CXX", "c++"), "-std=c++20", "-O3", "-pthread",
                          f"-DVYAK_CASE={number}", str(HERE / "reference.cpp"), *libs])
    return commands, builds


def sample(command, case):
    start = time.perf_counter_ns()
    proc = subprocess.run(command, capture_output=True, timeout=30)
    elapsed = time.perf_counter_ns() - start
    if (proc.returncode != case["exit"] or proc.stderr
            or proc.stdout != case["stdout"].encode("utf-8")):
        raise RuntimeError(
            f"{case['name']} {command} exit={proc.returncode} "
            f"stdout={proc.stdout[:256]!r} stderr={proc.stderr[:256]!r}"
        )
    return elapsed


def measure(commands, case, warmup, blocks, rng):
    """Validate every launch, including preflight and discarded warmup blocks."""
    for command in commands.values():
        sample(command, case)
    rows = []
    for i in range(warmup + blocks):
        order = list(commands)
        rng.shuffle(order)
        row = {label: sample(commands[label], case) for label in order}
        if i >= warmup:
            rows.append(row)
    return rows


def describe(samples):
    center = statistics.median(samples)
    result = {"median_ms": center / 1e6,
              "mad_ms": statistics.median(abs(x - center) for x in samples) / 1e6}
    if len(samples) >= 100:
        result["p95_ms"] = sorted(samples)[math.ceil(len(samples) * 0.95) - 1] / 1e6
    return result


def paired(rows, label, reference, seed):
    ratios = [row[label] / row[reference] for row in rows]
    result = {"median": statistics.median(ratios)}
    if len(rows) >= 30:
        # Resetting the seed uses the same resampled block indices for every pair.
        rng = random.Random(seed)
        medians = sorted(statistics.median(rng.choices(ratios, k=len(rows))) for _ in range(DRAWS))
        result["ci95"] = [medians[DRAWS // 40 - 1], medians[DRAWS * 39 // 40 - 1]]
    return result


def benchmark(case, compilers, args, seed):
    with tempfile.TemporaryDirectory(prefix="vyak-paired-") as tmp:
        commands, builds = build(case, Path(tmp), compilers)
        rows = measure(commands, case, args.warmup, args.blocks, random.Random(seed))
        # A separate invocation keeps GNU time out of all latency samples.
        rss = {}
        if Path("/usr/bin/time").is_file():
            peak = Path(tmp) / "peak"
            for label, command in commands.items():
                sample(["/usr/bin/time", "-f", "%M", "-o", str(peak), *command], case)
                rss[label] = int(peak.read_text().strip())
    stats = {k: describe([row[k] for row in rows]) for k in commands}
    ratios = {}
    for label in commands:
        if label in REFERENCES or label.startswith("base_"):
            continue
        refs = list(REFERENCES)
        if "base_" in compilers:
            refs.append("base_" + label)
        ratios[label] = {ref: paired(rows, label, ref, seed) for ref in refs}
    return {"workload": case, "builds": builds, "commands": commands, "seed": seed,
            "blocks_ns": rows, "latency": stats, "ratios": ratios, "peak_rss_kib": rss}


def summary(report):
    """Compact review table. Full precision, O2 and intervals live in the artifact."""
    lines = [
        "### Fresh process latency",
        "",
        f"Candidate `{report['compilers']['']['sha'][:12]}` on {report['host']['arch']}. "
        f"Medians in ms over {report['blocks']} blocks after {report['warmup']} warmups. "
        f"Seed {report['seed']}. Lower is faster.",
        "",
    ]
    labels = ["cranelift_O3", "llvm_O3", *REFERENCES]
    if "base_" in report["compilers"]:
        labels.extend(["base_cranelift_O3", "base_llvm_O3"])
    lines.extend(["| Workload | " + " | ".join(labels) + " |", "|---|" + "---:|" * len(labels)])
    for case in report["cases"]:
        values = [f"{case['latency'][label]['median_ms']:.3f}" for label in labels]
        lines.append(f"| {case['workload']['name']} | " + " | ".join(values) + " |")
    lines.extend(["", "Includes startup. Pipeline scheduling and JSON libraries differ. "
                  "See the artifact for raw times, paired ratios and toolchains.", ""])
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, help="second checkout with release vk and runtime")
    parser.add_argument("--blocks", type=int, default=30)
    parser.add_argument("--warmup", type=int, default=5)
    parser.add_argument("--seed", type=int, default=20270102)
    parser.add_argument("--out-json", type=Path, required=True)
    parser.add_argument("--summary", type=Path, help="append a Markdown table to this file")
    args = parser.parse_args()
    if args.blocks < 1 or args.warmup < 0:
        parser.error("blocks must be positive and warmup nonnegative")
    if (sys.platform != "linux" or platform.python_implementation() != "CPython"
            or sys.version_info < (3, 11)):
        parser.error("the paired runner currently requires Linux with CPython 3.11+")
    if args.summary and args.summary.resolve() == args.out_json.resolve():
        parser.error("summary and raw samples must use separate files")
    cases = workloads(HERE)
    compilers = {"": compiler(ROOT)}
    if args.baseline:
        compilers["base_"] = compiler(args.baseline.resolve())
    host = host_info()
    host["affinity"] = sorted(os.sched_getaffinity(0))
    governor = Path("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
    host["governor"] = governor.read_text().strip() if governor.is_file() else "unknown"
    report = {"metric": "fresh process wall time including startup", "host": host,
              "toolchains": toolchains(), "compilers": compilers,
              "blocks": args.blocks, "warmup": args.warmup, "seed": args.seed,
              "bootstrap_draws": DRAWS if args.blocks >= 30 else 0, "cases": []}
    print("HOST", host, flush=True)
    print("REVISIONS", {k or "candidate": v["sha"] for k, v in compilers.items()}, flush=True)
    for index, case in enumerate(cases):
        record = benchmark(case, compilers, args, args.seed + index)
        report["cases"].append(record)
        print("MEDIAN_MS", case["name"], json.dumps(
            {k: round(v["median_ms"], 4) for k, v in record["latency"].items()}), flush=True)
        print("RATIOS", case["name"], json.dumps(record["ratios"]), flush=True)
        print("PEAK_KIB", case["name"], json.dumps(record["peak_rss_kib"]), flush=True)
    # Never leave a partial JSON file that looks like a completed measurement.
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=args.out_json.parent,
                                     delete=False) as f:
        json.dump(report, f, indent=2, allow_nan=False)
        f.write("\n")
    os.replace(f.name, args.out_json)
    if args.summary:
        with args.summary.open("a", encoding="utf-8") as out:
            print(summary(report), file=out)


if __name__ == "__main__":
    main()
