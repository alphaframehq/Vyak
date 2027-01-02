#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "Usage: $0 <PHASE> <builder|verifier>" >&2
    exit 2
fi

PHASE="$1"
MODE="$2"

case "$PHASE" in
    0|1|2|3a|3b|4|5|6|7) ;;
    *)
        echo "Invalid phase: $PHASE" >&2
        exit 2
        ;;
esac

case "$MODE" in
    builder|verifier) ;;
    *)
        echo "Invalid mode: $MODE (expected builder or verifier)" >&2
        exit 2
        ;;
esac

export PATH="$HOME/.cargo/bin:$PATH"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

phase_gt() {
    local a="$1"
    local b="$2"
    python3 -c '
import sys
order = ["0", "1", "2", "3a", "3b", "4", "5", "6", "7"]
sys.exit(0 if order.index(sys.argv[1]) > order.index(sys.argv[2]) else 1)
' "$a" "$b"
}

audit_todo() {
    local todo_file="$1"
    python3 -c '
import re, sys
order = ["0", "1", "2", "3a", "3b", "4", "5", "6", "7"]
target_idx = order.index(sys.argv[2])
cur_idx = -1
bad = []
with open(sys.argv[1], encoding="utf-8") as f:
    for lineno, line in enumerate(f, 1):
        m = re.match(r"^##\s+Phase\s+([0-9]+[ab]?)\b", line)
        if m:
            cur_idx = order.index(m.group(1))
        if 0 <= cur_idx <= target_idx:
            s = line.lstrip()
            if s.startswith("- [ ]") or s.startswith("- [~]") or s.startswith("- [!]"):
                bad.append(f"L{lineno}: {line.strip()}")
if bad:
    print("FAIL: Incomplete or blocked tasks in phases <= " + sys.argv[2] + ":", file=sys.stderr)
    for b in bad:
        print("  " + b, file=sys.stderr)
    sys.exit(1)
print(f"PASS: TODO.md audit clean for phases <= {sys.argv[2]}.")
' "$todo_file" "$PHASE"
}

audit_no_stubs() {
    local dir="$1"
    if grep -rnE --exclude-dir=mutants 'todo!\(|unimplemented!\(|//.*\b(TODO|FIXME)\b' "$dir/crates"; then
        echo "FAIL: Stub macros or TODO/FIXME comments found in crates/." >&2
        exit 1
    fi
    echo "PASS: Zero stubs/TODO/FIXME in crates/."
}

run_checks_in_dir() {
    local WORK="$1"
    local ART_DIR="$WORK/artifacts/gate-$PHASE"
    mkdir -p "$ART_DIR"
    cd "$WORK"

    echo "=== Gate Phase $PHASE ($MODE) in $WORK ==="
    audit_todo "$WORK/TODO.md"
    audit_no_stubs "$WORK"

    echo "==> cargo fmt --all -- --check"
    cargo fmt --all -- --check

    echo "==> cargo build --workspace"
    cargo build --workspace

    if ! phase_gt "5" "$PHASE"; then
        echo "==> cargo build -p vyak-runtime"
        cargo build -p vyak-runtime
    fi

    echo "==> PROPTEST_CASES=2000 cargo test --workspace"
    PROPTEST_CASES=2000 cargo test --workspace

    echo "==> cargo clippy --workspace --all-targets -- -D warnings"
    cargo clippy --workspace --all-targets -- -D warnings

    if [[ "$PHASE" == "6" || "$PHASE" == "7" ]]; then
        export VYAK_PROVENANCE_OUT="$ART_DIR/backend_provenance.json"
        echo "==> Differential backend tests & clippy"
        cargo test -p vyak-tests --features differential --test diff_backends
        cargo clippy -p vyak-tests --all-targets --features differential -- -D warnings
        python3 -c '
import json, sys
p = sys.argv[1]
data = json.load(open(p, encoding="utf-8"))
assert data.get("mismatch_count") == 0, f"Mismatches found: {data}"
fixtures = data.get("fixtures", [])
assert len(fixtures) > 0, "No differential fixtures recorded"
count = len(fixtures)
print(f"PASS: Differential provenance verified ({count} fixtures, 0 mismatches).")
' "$VYAK_PROVENANCE_OUT"
    fi

    if [[ "$PHASE" != "0" ]]; then
        echo "==> scripts/check_coverage.py --phase $PHASE"
        python3 "$WORK/scripts/check_coverage.py" --phase "$PHASE" --out "$ART_DIR/coverage_matrix.md"
    fi

    if [[ "$PHASE" == "2" || "$PHASE" == "3a" || "$PHASE" == "3b" || "$PHASE" == "6" ]]; then
        echo "==> scripts/check_seeded_bugs.sh $PHASE"
        bash "$WORK/scripts/check_seeded_bugs.sh" "$PHASE"
    fi
}

if [[ "$MODE" == "builder" ]]; then
    run_checks_in_dir "$REPO_ROOT"
    PYTHON_BIN="python3"
    if [[ -x "$REPO_ROOT/.venv/bin/python" ]]; then
        PYTHON_BIN="$REPO_ROOT/.venv/bin/python"
    fi
    "$PYTHON_BIN" "$REPO_ROOT/scripts/generate_guide_pdf.py" --phase "$PHASE" --status builder
    cat > "$REPO_ROOT/artifacts/gate-$PHASE/builder_summary.md" <<EOF
# Gate Phase $PHASE Builder Summary

- Workspace: \`<REPO>\`
- Host: \`$(uname -srm)\`
- Rustc: \`$(rustc --version)\`
- Cargo: \`$(cargo --version)\`
- Status: BUILDER-COMPLETE (verifier pending)
EOF
    echo "PASS: Builder gate for Phase $PHASE completed."
    exit 0
fi

# Verifier mode: isolated clean detached git worktree of HEAD
WORK_PARENT="$(mktemp -d)"
WORK="$WORK_PARENT/worktree"
cleanup_worktree() {
    git -C "$REPO_ROOT" worktree remove --force "$WORK" >/dev/null 2>&1 || true
    rm -rf "$WORK_PARENT"
}
trap cleanup_worktree EXIT

git -C "$REPO_ROOT" worktree add --detach "$WORK" HEAD >/dev/null
rm -rf "$WORK/artifacts/gate-$PHASE"
unset CARGO_TARGET_DIR || true

if [[ -d "$REPO_ROOT/.venv" && ! -e "$WORK/.venv" ]]; then
    ln -s "$REPO_ROOT/.venv" "$WORK/.venv"
fi

# Oracle check for phases 4, 6, 7
if [[ "$PHASE" == "4" || "$PHASE" == "6" || "$PHASE" == "7" ]]; then
    if [[ -z "${VYAK_ORACLE_FILE:-}" || ! -f "$VYAK_ORACLE_FILE" ]]; then
        echo "FAIL: VYAK_ORACLE_FILE must point to an existing oracle file for Phase $PHASE verifier." >&2
        exit 1
    fi
    HEAD_REV="$(git -C "$WORK" rev-parse HEAD)"
    python3 -c '
import sys
text = open(sys.argv[1], encoding="utf-8").read()
head = sys.argv[2]
assert f"commit: {head}" in text, f"Oracle file missing commit: {head}"
assert "seed:" in text, "Oracle file missing seed:"
lines = [l.strip() for l in text.splitlines() if l.strip()]
assert lines and lines[-1] == "RESULT: PASS", f"Oracle final line must be RESULT: PASS, got {lines[-1] if lines else None}"
print("PASS: Oracle file validated against HEAD " + head)
' "$VYAK_ORACLE_FILE" "$HEAD_REV"
fi

run_checks_in_dir "$WORK"

# Copy generated artifacts back to main repo
mkdir -p "$REPO_ROOT/artifacts/gate-$PHASE"
cp -a "$WORK/artifacts/gate-$PHASE/." "$REPO_ROOT/artifacts/gate-$PHASE/"

SESSION_ID="${VYAK_SESSION_ID:-verifier-session-unset}"
HEAD_REV="$(git -C "$REPO_ROOT" rev-parse HEAD)"
HOST_INFO="$(uname -srm)"

cat > "$REPO_ROOT/artifacts/gate-$PHASE/verifier_signoff.md" <<EOF
# Gate Phase $PHASE Verifier Sign-Off

- Phase: \`$PHASE\`
- Verified Commit: \`$HEAD_REV\`
- Verifier Session ID: \`$SESSION_ID\`
- Host (\`uname -srm\`): \`$HOST_INFO\`
- Result: VERIFIED
EOF

cd "$REPO_ROOT"
python3 "$REPO_ROOT/scripts/promote_gate.py" "$PHASE"

python3 -c '
from pathlib import Path
import sys
p = Path("VERIFICATION_REPORT.md")
text = p.read_text(encoding="utf-8")
host = sys.argv[1]
phase = sys.argv[2]
rev = sys.argv[3]
text = text.replace("Pending Phase 0 verification", host)
text = text.replace("linux/aarch64`: PENDING (active host)", "linux/aarch64`: VERIFIED")
entry = f"- Phase {phase}: VERIFIED at commit `{rev}` on `{host}`"
if entry not in text:
    if "*(Populated automatically" in text:
        text = text.replace("*(Populated automatically as each phase passes `scripts/verify_gate.sh`.)*", entry)
    else:
        text = text.rstrip() + "\n" + entry + "\n"
p.write_text(text, encoding="utf-8")
' "$HOST_INFO" "$PHASE" "$HEAD_REV"

PYTHON_BIN="python3"
if [[ -x "$REPO_ROOT/.venv/bin/python" ]]; then
    PYTHON_BIN="$REPO_ROOT/.venv/bin/python"
fi
"$PYTHON_BIN" "$REPO_ROOT/scripts/generate_guide_pdf.py" --phase "$PHASE" --status verified

echo "PASS: Verifier gate for Phase $PHASE completed and promoted."
