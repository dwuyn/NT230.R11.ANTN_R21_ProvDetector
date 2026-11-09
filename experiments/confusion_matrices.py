"""Render balanced confusion matrices from main result JSON files.

Usage:
    python experiments/confusion_matrices.py experiments/results/WS12_*.json ...
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

METHODS = ["provdetector", "rule_heuristic", "whitelist", "anomaly_score", "frequency_score"]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", nargs="+", help="main result JSON files")
    parser.add_argument(
        "--out",
        default="experiments/results/confusion-matrices.md",
        help="output Markdown file",
    )
    args = parser.parse_args()

    lines = [
        "# Confusion matrices (balanced test, t=3)",
        "",
        "| Train → Test | Method | TN | FP | FN | TP |",
        "|---|---|---|---|---|---|",
    ]
    for path in map(Path, args.results):
        data = json.loads(path.read_text())
        cfg = data["config"]
        tag = f"{cfg['train_dataset']}→{cfg['test_dataset']}"
        for method in METHODS:
            metrics = data.get("methods", {}).get(method, {}).get("balanced")
            if not metrics:
                continue
            lines.append(
                f"| {tag} | {method} | {metrics['tn']} | {metrics['fp']} | "
                f"{metrics['fn']} | {metrics['tp']} |"
            )
    Path(args.out).write_text("\n".join(lines) + "\n")
    print(args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
