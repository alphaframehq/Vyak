#!/usr/bin/env python3
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PHASE_ORDER = ["0", "1", "2", "3a", "3b", "4", "5", "6", "7"]


def phase_rank(p: str) -> int:
    if p not in PHASE_ORDER:
        raise SystemExit(f"Unknown phase identifier: {p}")
    return PHASE_ORDER.index(p)


def promote(target_phase: str) -> None:
    target_idx = phase_rank(target_phase)

    todo_path = REPO_ROOT / "TODO.md"
    cur_idx = -1
    out_lines = []
    promoted_tasks = 0
    for line in todo_path.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^##\s+Phase\s+([0-9]+[ab]?)\b", line)
        if m:
            cur_idx = phase_rank(m.group(1))
        if 0 <= cur_idx <= target_idx and line.lstrip().startswith("- [x]"):
            line = line.replace("- [x]", "- [V]", 1)
            promoted_tasks += 1
        out_lines.append(line)
    todo_path.write_text("\n".join(out_lines) + "\n", encoding="utf-8")

    prog_path = REPO_ROOT / "PROGRESS.md"
    prog_lines = []
    matched_rows = 0
    for line in prog_path.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^\|\s*Phase\s+([0-9]+[ab]?)\s*\|", line)
        if m and phase_rank(m.group(1)) == target_idx:
            new_line, count = re.subn(
                r"\[(x|~| |V)\]\s*(BUILDER-COMPLETE|IN-PROGRESS|PENDING|VERIFIED)",
                "[V] VERIFIED",
                line,
                count=1,
            )
            if count != 1:
                raise SystemExit(
                    f"FAIL: Could not update status cell in PROGRESS.md row: {line}"
                )
            line = new_line
            matched_rows += 1
        prog_lines.append(line)

    if matched_rows != 1:
        raise SystemExit(
            f"FAIL: Expected exactly 1 PROGRESS.md row for Phase {target_phase}, found {matched_rows}"
        )

    prog_path.write_text("\n".join(prog_lines) + "\n", encoding="utf-8")
    print(f"Promoted {promoted_tasks} task(s) and updated PROGRESS.md for Phase {target_phase}.")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: promote_gate.py <PHASE>")
    promote(sys.argv[1])
