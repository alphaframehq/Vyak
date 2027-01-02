#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$PATH"

if [[ $# -ne 1 ]]; then
    echo "Usage: $0 <PHASE>" >&2
    exit 2
fi

PHASE="$1"
case "$PHASE" in
    2|3a|3b|6) ;;
    0|1|4|5|7)
        echo "No mutant fault-injection required for Phase $PHASE."
        exit 0
        ;;
    *)
        echo "Unknown phase: $PHASE" >&2
        exit 2
        ;;
esac

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

MUTANT_DIR="crates/vyak-tests/mutants/gate-$PHASE"
if [[ ! -d "$MUTANT_DIR" ]]; then
    echo "FAIL: Missing mutant directory: $MUTANT_DIR" >&2
    exit 1
fi

shopt -s nullglob
PATCHES=("$MUTANT_DIR"/*.patch)
shopt -u nullglob

if [[ ${#PATCHES[@]} -eq 0 ]]; then
    echo "FAIL: No .patch mutants found in $MUTANT_DIR" >&2
    exit 1
fi

ACTIVE_PATCH=""
cleanup() {
    if [[ -n "$ACTIVE_PATCH" ]]; then
        git apply -R "$ACTIVE_PATCH" >/dev/null 2>&1 || git checkout -- crates/ >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT

TEST_CMD=(cargo test --workspace)
if [[ "$PHASE" == "6" ]]; then
    TEST_CMD=(cargo test -p vyak-tests --features differential --test diff_backends)
fi

for patch in "${PATCHES[@]}"; do
    echo "==> Testing mutant: $patch"
    git apply "$patch"
    ACTIVE_PATCH="$patch"

    set +e
    "${TEST_CMD[@]}" >/tmp/vyak-mutant-test.log 2>&1
    rc=$?
    set -e

    git apply -R "$patch"
    ACTIVE_PATCH=""

    if [[ $rc -eq 0 || $rc -eq 127 ]]; then
        echo "FAIL: Mutant $patch was NOT caught by tests (exit code $rc)!" >&2
        cat /tmp/vyak-mutant-test.log >&2 || true
        exit 1
    fi
    echo "PASS: Mutant $patch caught (exit code $rc)."
done

echo "PASS: All ${#PATCHES[@]} mutants for Phase $PHASE were caught."
