import json
import random
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import compare
from run_benchmarks import stats_ms


class MeasurementTests(unittest.TestCase):
    def test_source_manifest_and_tamper_detection(self):
        self.assertEqual(len(compare.workloads(compare.HERE)), 8)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "benchmarks"
            shutil.copytree(compare.HERE, root)
            (root / "07_json_heavy.vk").write_text("changed")
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                compare.workloads(root)
            manifest = root / "workloads.json"
            data = json.loads(manifest.read_text())
            data["cases"][-1] = data["cases"][0]
            manifest.write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError, "exactly once"):
                compare.workloads(root)

    def test_median_percentile_and_dispersion(self):
        self.assertEqual(stats_ms([1, 2, 3, 4])["median_ms"], 2.5)
        self.assertEqual(stats_ms(list(range(1, 21)))["p95_ms"], 19)
        self.assertEqual(compare.describe([1_000_000, 3_000_000]), {"median_ms": 2, "mad_ms": 1})
        self.assertEqual(compare.describe([i * 10**6 for i in range(1, 101)])["p95_ms"], 95)
        with self.assertRaises(ValueError):
            stats_ms([])

    def test_pairs_never_divide_separate_medians(self):
        rows = [{"a": 1, "b": 1}, {"a": 2, "b": 100}, {"a": 300, "b": 200}]
        self.assertEqual(compare.paired(rows, "a", "b", 4), {"median": 1})
        both = compare.paired(rows * 10, "a", "b", 9)
        self.assertEqual(both, compare.paired(rows * 10, "a", "b", 9))
        self.assertEqual(both["median"], 1)
        self.assertLessEqual(both["ci95"][0], 1)
        self.assertGreaterEqual(both["ci95"][1], 1)
        ties = compare.paired([{"a": 4, "b": 2}] * 30, "a", "b", 2)
        self.assertEqual(ties["ci95"], [2, 2])

    def test_seeded_blocks_cover_every_program_and_exclude_warmups(self):
        commands = {k: [k] for k in ["a", "b", "c", "d"]}
        def blocks():
            with patch.object(compare, "sample", side_effect=range(32)) as sample:
                rows = compare.measure(commands, {}, 2, 5, random.Random(8))
                self.assertEqual(sample.call_count, 32)
                return rows
        result = blocks()
        self.assertEqual(len(result), 5)
        self.assertEqual(result, blocks())
        self.assertEqual(min(result[0].values()), 12)
        self.assertTrue(all(set(row) == set(commands) for row in result))
        self.assertGreater(len({tuple(row) for row in result}), 1)

    def test_exact_bytes_exit_stderr_and_timeout(self):
        case = {"name": "test", "stdout": "42\n", "exit": 0}
        self.assertGreater(compare.sample([sys.executable, "-c", "print(42)"], case), 0)
        for program in ["print(43)", "print(42, end='')", "print(42); exit(1)",
                        "import sys; print(42); print('warning', file=sys.stderr)"]:
            with self.assertRaises(RuntimeError):
                compare.sample([sys.executable, "-c", program], case)
        with patch("subprocess.run", side_effect=subprocess.TimeoutExpired(["sample"], 30)):
            with self.assertRaises(subprocess.TimeoutExpired):
                compare.sample(["sample"], case)

    def test_summary_keeps_the_control_and_c_separate_from_cpp(self):
        names = ["cranelift_O3", "llvm_O3", *compare.REFERENCES, "base_cranelift_O3", "base_llvm_O3"]
        data = {"compilers": {"": {"sha": "abcdef"}, "base_": {}}, "host": {"arch": "x86_64"},
                "blocks": 30, "warmup": 5, "seed": 9, "cases": [
                    {"workload": {"name": "case"}, "latency": {
                        label: {"median_ms": i} for i, label in enumerate(names)}}]}
        table = compare.summary(data)
        self.assertIn(" | cpp20 | c | python | base_cranelift_O3 | base_llvm_O3 |", table)
        self.assertIn("| case | 0.000 | 1.000 | 2.000 | 3.000 | 4.000 | 5.000 | 6.000 | 7.000 |", table)

    def test_invalid_counts_rejected_before_compiling(self):
        for script, flags in [
            ("compare.py", ["--blocks", "0", "--out-json", "out.json"]),
            ("compare.py", ["--warmup", "-1", "--out-json", "out.json"]),
            ("run_benchmarks.py", ["--iters", "0"]),
            ("run_benchmarks.py", ["--sustained-warmup", "-1"]),
        ]:
            proc = subprocess.run([sys.executable, compare.HERE / script, *flags],
                                  capture_output=True, timeout=10)
            self.assertEqual(proc.returncode, 2, proc.stderr)
            self.assertIn(b"must be positive", proc.stderr)


if __name__ == "__main__":
    unittest.main()
