"""Summarise WS12 seed-variance runs with mean, sample std, and 95% CI.

Usage:
    python experiments/seed_variance.py experiments/results/WS12_WS12_k20_*seed*.json

Only JSON files produced by src.experiment (plus the optional post-hoc
frequency baseline) are required.  The 95% CI is the t-interval
mean ± t(0.975, n-1) · s / sqrt(n), not a normal approximation.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np
from scipy import stats

COLUMNS = [
    ("prov_f1", "provdetector", "balanced", "f1"),
    ("prov_fpr", "provdetector", "balanced", "fpr"),
    ("prov_full_f1", "provdetector", "full", "f1"),
    ("prov_auroc", "provdetector", None, "auroc"),
    ("freq_f1", "frequency_score", "balanced", "f1"),
    ("freq_fpr", "frequency_score", "balanced", "fpr"),
    ("freq_auroc", "frequency_score", None, "auroc"),
]


def _value(data: dict, method: str, split: str | None, metric: str) -> float | None:
    if split is None:
        block = data.get("instance_ranking", {}).get(method)
    else:
        block = data.get("methods", {}).get(method, {}).get(split)
    if not block or metric not in block:
        return None
    return float(block[metric])


def _is_main_run(data: dict, dataset: str) -> bool:
    """Keep only in-dataset, rare-path, LOF, random-split, noise-free runs."""
    cfg = data.get("config", {})
    return (
        cfg.get("train_dataset") == dataset
        and cfg.get("test_dataset") == dataset
        and int(cfg.get("k", -1)) == 20
        and cfg.get("path_mode", "rare") == "rare"
        and cfg.get("detector", "lof") == "lof"
        and cfg.get("split_mode", "random") == "random"
        and float(cfg.get("noise", 0.0)) == 0.0
    )


def _paths(arguments: list[str]) -> list[Path]:
    paths: list[Path] = []
    for argument in map(Path, arguments):
        if argument.is_dir():
            paths.extend(sorted(argument.glob("*.json")))
        else:
            paths.append(argument)
    return paths


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "results",
        nargs="+",
        help="seed result JSON files or a results directory (main runs are auto-selected)",
    )
    parser.add_argument("--dataset", default="WS12", help="dataset tag to summarise")
    args = parser.parse_args()

    rows: list[dict[str, float | int | None]] = []
    seen: set[int] = set()
    for path in _paths(args.results):
        data = json.loads(path.read_text())
        if not isinstance(data, dict) or "config" not in data:
            continue
        if not _is_main_run(data, args.dataset):
            continue
        seed = int(data["config"]["seed"])
        if seed in seen:
            continue
        seen.add(seed)
        row: dict[str, float | int | None] = {"seed": seed}
        for key, method, split, metric in COLUMNS:
            row[key] = _value(data, method, split, metric)
        rows.append(row)
    rows.sort(key=lambda row: int(row["seed"]))

    header = "| Seed | Prov F1 | Prov FPR | Prov full F1 | Prov AUROC | Freq F1 | Freq FPR | Freq AUROC |"
    print(header)
    print("|---|---|---|---|---|---|---|---|")
    for row in rows:
        values = []
        for key, *_ in COLUMNS:
            value = row[key]
            values.append("n/a" if value is None else f"{value:.3f}")
        print(f"| {row['seed']} | " + " | ".join(values) + " |")

    n = len(rows)
    if n < 2:
        print("\nNeed at least two seeds for a variance estimate.")
        return 0
    t_crit = float(stats.t.ppf(0.975, df=n - 1))
    print("\n| Metric | Mean | Std (sample) | 95% CI half-width | 95% CI |")
    print("|---|---|---|---|---|")
    for key, *_ in COLUMNS:
        values = np.asarray([row[key] for row in rows if row[key] is not None], dtype=float)
        if len(values) < 2:
            print(f"| {key} | n/a | n/a | n/a | n/a |")
            continue
        mean = float(np.mean(values))
        std = float(np.std(values, ddof=1))
        half = t_crit * std / np.sqrt(len(values))
        print(f"| {key} | {mean:.3f} | {std:.3f} | {half:.3f} | [{mean - half:.3f}, {mean + half:.3f}] |")
    print(f"\nSeeds: n={n}; t(0.975, df={n - 1})={t_crit:.3f}; std is sample std (ddof=1).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
