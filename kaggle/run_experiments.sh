#!/usr/bin/env bash
# Run the full R21 experiment matrix on Kaggle. Assumes:
#   - repo checkout at /kaggle/working/repo
#   - .venv created with Python 3.12 and requirements installed
#   - data symlinked at data/raw/pku and data/raw-provninja
set -euo pipefail
cd "$(dirname "$0")/.."

PY=.venv/bin/python
SEED=20261025
export PYTHONHASHSEED="$SEED"
export PYTHONPATH=.

run() {
  echo "=== $* ==="
  "$PY" -m src.experiment "$@"
}

# Main configurations
run --train WS12 --test WS12 --seed "$SEED"
run --train W10  --test W10  --seed "$SEED"
run --train W10  --test WS12 --seed "$SEED"
run --train WS12 --test W10  --seed "$SEED"

# Temporal splits
run --train WS12 --test WS12 --seed "$SEED" --split temporal
run --train W10  --test W10  --seed "$SEED" --split temporal

# WS12 seed variance
for seed in 1 2 3 4; do
  run --train WS12 --test WS12 --seed "$seed"
done

# Add the continuous frequency-only baseline to every main/temporal/seed JSON.
"$PY" experiments/frequency_baseline.py \
  experiments/results/WS12_WS12_k20_L5_rare_lof_random_noise0_seed20261025.json \
  experiments/results/W10_W10_k20_L5_rare_lof_random_noise0_seed20261025.json \
  experiments/results/W10_WS12_k20_L5_rare_lof_random_noise0_seed20261025.json \
  experiments/results/WS12_W10_k20_L5_rare_lof_random_noise0_seed20261025.json \
  experiments/results/WS12_WS12_k20_L5_rare_lof_temporal_noise0_seed20261025.json \
  experiments/results/W10_W10_k20_L5_rare_lof_temporal_noise0_seed20261025.json \
  experiments/results/WS12_WS12_k20_L5_rare_lof_random_noise0_seed1.json \
  experiments/results/WS12_WS12_k20_L5_rare_lof_random_noise0_seed2.json \
  experiments/results/WS12_WS12_k20_L5_rare_lof_random_noise0_seed3.json \
  experiments/results/WS12_WS12_k20_L5_rare_lof_random_noise0_seed4.json

# Post-hoc victim-level evaluation (attack-process predictions re-labeled).
"$PY" experiments/victim_eval.py \
  experiments/results/WS12_WS12_k20_L5_rare_lof_random_noise0_seed20261025_predictions.csv \
  experiments/results/WS12_WS12_k20_L5_rare_lof_random_noise0_seed20261025.json \
  --dataset WS12 --victim-mode first-benign \
  --out experiments/results/victim-level-WS12.md
"$PY" experiments/victim_eval.py \
  experiments/results/W10_W10_k20_L5_rare_lof_random_noise0_seed20261025_predictions.csv \
  experiments/results/W10_W10_k20_L5_rare_lof_random_noise0_seed20261025.json \
  --dataset W10 --victim-mode first-benign \
  --out experiments/results/victim-level-W10.md

# Error analysis and aggregate tables.
"$PY" experiments/analyze_errors.py \
  experiments/results/WS12_WS12_k20_L5_rare_lof_random_noise0_seed20261025_predictions.csv \
  --dataset WS12 --out experiments/results/error-analysis-WS12.md
"$PY" experiments/analyze_errors.py \
  experiments/results/W10_W10_k20_L5_rare_lof_random_noise0_seed20261025_predictions.csv \
  --dataset W10 --out experiments/results/error-analysis-W10.md

"$PY" experiments/format_results.py \
  experiments/results/WS12_WS12_k20_L5_rare_lof_random_noise0_seed20261025.json \
  experiments/results/W10_W10_k20_L5_rare_lof_random_noise0_seed20261025.json \
  experiments/results/W10_WS12_k20_L5_rare_lof_random_noise0_seed20261025.json \
  experiments/results/WS12_W10_k20_L5_rare_lof_random_noise0_seed20261025.json
"$PY" experiments/confusion_matrices.py \
  experiments/results/WS12_WS12_k20_L5_rare_lof_random_noise0_seed20261025.json \
  experiments/results/W10_W10_k20_L5_rare_lof_random_noise0_seed20261025.json \
  experiments/results/W10_WS12_k20_L5_rare_lof_random_noise0_seed20261025.json \
  experiments/results/WS12_W10_k20_L5_rare_lof_random_noise0_seed20261025.json
"$PY" experiments/seed_variance.py experiments/results

"$PY" scripts/check_leakage.py experiments/results/cache
cd experiments/results
zip -qr /kaggle/working/r21-results.zip .
echo "Wrote /kaggle/working/r21-results.zip"
