"""Summarise multi-seed victim-mode results with 95% t-intervals."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np
from scipy import stats

METHODS = ["provdetector", "anomaly_score"]


def _rows(results_dir: Path, dataset: str, depth: int) -> list[dict]:
    rows = []
    for path in sorted(results_dir.glob(f"victim-mode-{dataset}-d{depth}-seed*.json")):
        data = json.loads(path.read_text())
        rows.append(data)
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results-dir", default="experiments/results")
    parser.add_argument("--dataset", default="W10")
    parser.add_argument("--depths", nargs="+", type=int, default=[2, 5])
    parser.add_argument("--out", default="experiments/results/victim-mode-seed-variance.md")
    args = parser.parse_args()

    results_dir = Path(args.results_dir)
    lines = [
        "# Victim-mode seed variance",
        "",
        (
            f"Dataset **{args.dataset}**, victim mode `first-benign`, graph depths "
            f"{', '.join(map(str, args.depths))}."
        ),
        "",
        "| Depth | Method | Set | n | Mean F1 | Std | 95% CI | Mean recall |",
        "|---:|---|---|---:|---:|---:|---|---:|",
    ]
    for depth in args.depths:
        rows = _rows(results_dir, args.dataset, depth)
        if not rows:
            continue
        for method in METHODS:
            for split in ("full", "balanced"):
                values = np.asarray(
                    [row["methods"][method][split]["f1"] for row in rows], dtype=float
                )
                recalls = np.asarray(
                    [row["methods"][method][split]["recall"] for row in rows], dtype=float
                )
                n = len(values)
                mean = float(np.mean(values))
                std = float(np.std(values, ddof=1)) if n > 1 else 0.0
                if n > 1:
                    half = float(stats.t.ppf(0.975, df=n - 1) * std / np.sqrt(n))
                    ci = f"[{mean - half:.3f}, {mean + half:.3f}]"
                else:
                    ci = "n/a"
                lines.append(
                    f"| {depth} | {method} | {split} | {n} | {mean:.3f} | "
                    f"{std:.3f} | {ci} | {float(np.mean(recalls)):.3f} |"
                )

    lines += [
        "",
        (
            "95% CI is the t-interval `mean ± t(0.975, n−1)·s/√n`; seeds are the "
            "`--seed` values in the result filenames."
        ),
        "",
    ]
    out = Path(args.out)
    out.write_text("\n".join(lines))
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
