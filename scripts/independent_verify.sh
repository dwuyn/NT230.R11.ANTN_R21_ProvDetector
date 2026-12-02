#!/usr/bin/env bash
# Clean-room independent verification for the R21 reproduction.
#
# The script snapshots the current git HEAD (not the working tree), builds a
# fresh Docker image, mounts raw data read-only, then runs:
#   make env && make test && make ingest && make ws12
# It compares the resulting WS12 balanced F1 with the committed reference.
#
# Usage:
#   bash scripts/independent_verify.sh
#
# The raw data must exist at data/raw/pku (Windows W10/WS12). No local venv or
# cache is used; the container has its own .venv.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="${TMPDIR:-/tmp}/r21-independent-verify"
SRC="$WORK/src"
CLEAN="$WORK/clean"
RESULTS="$WORK/results"
EXPECTED_F1="0.915"

rm -rf "$WORK"
mkdir -p "$SRC" "$CLEAN" "$RESULTS"

echo "== snapshot HEAD =="
git -C "$ROOT" archive HEAD | tar -x -C "$SRC"

echo "== build clean image =="
docker build -t r21-independent-verify "$SRC"

echo "== clean-room run (env, tests, ingest, WS12) =="
docker run --rm \
  -v "$ROOT/data/raw:/app/data/raw:ro" \
  -v "$CLEAN:/app/data/clean" \
  -v "$RESULTS:/app/experiments/results" \
  r21-independent-verify \
  bash -lc 'make env && make test && make ingest && make ws12'

RESULT_JSON="$RESULTS/WS12_WS12_k20_L5_rare_lof_random_noise0_seed20261025.json"
ACTUAL_F1="$("$ROOT/.venv/bin/python" - "$RESULT_JSON" <<'PY'
import json
import sys
from pathlib import Path
data = json.loads(Path(sys.argv[1]).read_text())
print(f"{data['methods']['provdetector']['balanced']['f1']:.3f}")
PY
)"

echo "== result =="
echo "expected balanced F1: $EXPECTED_F1"
echo "actual   balanced F1: $ACTUAL_F1"

if [ "$ACTUAL_F1" != "$EXPECTED_F1" ]; then
  echo "FAIL: clean-room result does not match the committed reference"
  exit 1
fi

echo "PASS: clean-room rerun reproduced the committed WS12 result"
echo "Results: $RESULTS"
