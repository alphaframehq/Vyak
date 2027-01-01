#!/usr/bin/env python3
import argparse
import re
import sys
from pathlib import Path

PHASE_ORDER = ["0", "1", "2", "3a", "3b", "4", "5", "6", "7"]


def phase_rank(p: str) -> int:
    if p not in PHASE_ORDER:
        raise SystemExit(f"Unknown phase identifier: {p}")
    return PHASE_ORDER.index(p)


def main() -> int:
    parser = argparse.ArgumentParser(description="Check SPEC.md rule coverage in crates/")
    parser.add_argument("--phase", required=True, help="Target gate phase")
    parser.add_argument("--out", help="Optional markdown output path")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    spec_text = (repo_root / "SPEC.md").read_text(encoding="utf-8")
    rules = re.findall(r"\[([A-Z]{2}-\d+)\|P([0-9]+[ab]?)\]", spec_text)
    if not rules:
        print("FAIL: No [RULE-ID|PHASE] tags found in SPEC.md", file=sys.stderr)
        return 1

    target_idx = phase_rank(args.phase)
    required_rules = [(rid, rphase) for (rid, rphase) in rules if phase_rank(rphase) <= target_idx]

    search_files = []
    crates_dir = repo_root / "crates"
    for ext in ("*.rs", "*.vk"):
        search_files.extend(crates_dir.rglob(ext))

    corpus = {}
    for p in search_files:
        try:
            corpus[p] = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue

    missing = []
    rows = []
    for rid, rphase in required_rules:
        hits = [str(p.relative_to(repo_root)) for p, txt in corpus.items() if rid in txt]
        status = "COVERED" if hits else "MISSING"
        if not hits:
            missing.append(rid)
        rows.append((rid, rphase, len(hits), status))

    lines = [
        f"# Rule Coverage Matrix (Phase <= {args.phase})",
        "",
        "| Rule ID | Phase | References | Status |",
        "| --- | --- | ---: | --- |",
    ]
    for rid, rphase, count, status in rows:
        lines.append(f"| {rid} | P{rphase} | {count} | {status} |")
    report = "\n".join(lines) + "\n"

    print(report)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(report, encoding="utf-8")

    if missing:
        print(f"FAIL: Missing rule coverage for: {', '.join(missing)}", file=sys.stderr)
        return 1
    print(f"PASS: All {len(required_rules)} rules up to Phase {args.phase} are covered.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
