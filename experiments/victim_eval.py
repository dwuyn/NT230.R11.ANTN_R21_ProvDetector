"""Post-hoc victim-level evaluation from existing attack-process predictions.

The paper labels the victim program (the process abused by malware), while the
PKU traces label the attack process (`is_warn` on Process/Start).  This script
re-labels the existing per-instance decisions at victim level without rerunning
path selection or doc2vec:

* victim mode `first-benign`: walk the parent chain from each malicious
  instance and stop at the first instance with label 0 (the first non-attack
  process).  This is the closest cheap approximation to the paper's victim.
* victim mode `immediate-parent`: use the immediate parent, even if it is also
  an attack process.
* victim mode `chain-root`: climb to the top of the spawn chain.

Negatives are benign test instances plus anomaly-trace instances with label 0
that are neither victims nor descendants of a malicious process.  This is a
post-hoc approximation: the graph was selected for the attack-process unit and
depth-2 expansion may not include the full chain.  Results are reported as a
first estimate, not as an end-to-end victim-mode experiment.
"""
from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path

import numpy as np
import pandas as pd

from src.util.metrics import binary_metrics

DECISION_METHODS = ["provdetector", "rule", "whitelist", "anomaly_score"]
SEED = 20261025


def _children(instances: pd.DataFrame) -> dict[int, list[int]]:
    result: dict[int, list[int]] = defaultdict(list)
    for child, parent in instances["parent"].items():
        if int(parent) >= 0:
            result[int(parent)].append(int(child))
    return result


def _descendants(instance: int, children: dict[int, list[int]], depth: int = 2) -> set[int]:
    result: set[int] = set()
    frontier = [int(instance)]
    for _ in range(depth):
        next_frontier: list[int] = []
        for parent in frontier:
            for child in children.get(parent, []):
                result.add(child)
                next_frontier.append(child)
        frontier = next_frontier
    return result


def _first_benign(instance: int, instances: pd.DataFrame) -> int | None:
    current = int(instance)
    for _ in range(32):
        parent = int(instances.loc[current, "parent"])
        if parent < 0 or parent not in instances.index:
            return None
        current = parent
        if int(instances.loc[current, "label"]) == 0:
            return current
    return None


def _chain_root(instance: int, instances: pd.DataFrame) -> int | None:
    current = int(instance)
    for _ in range(32):
        parent = int(instances.loc[current, "parent"])
        if parent < 0 or parent not in instances.index:
            return current
        name = str(instances.loc[parent, "name"])
        if not name or name == "unknown":
            return current
        current = parent
    return current


def _victims(malicious: list[int], instances: pd.DataFrame, mode: str) -> set[int]:
    result: set[int] = set()
    for instance in malicious:
        if mode == "immediate-parent":
            parent = int(instances.loc[instance, "parent"])
            if parent >= 0 and parent in instances.index:
                result.add(parent)
        elif mode == "first-benign":
            victim = _first_benign(instance, instances)
            if victim is not None:
                result.add(victim)
        elif mode == "chain-root":
            root = _chain_root(instance, instances)
            if root is not None:
                result.add(root)
        else:
            raise ValueError(f"unknown victim mode: {mode}")
    return result


def _frequency_decisions(pred: pd.DataFrame, result_json: Path) -> pd.Series | None:
    if "frequency_score" not in pred:
        return None
    data = json.loads(result_json.read_text())
    threshold = data.get("frequency_threshold")
    if threshold is None:
        return None
    return (pred["frequency_score"] > float(threshold)).astype(int)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("predictions", help="predictions CSV from src.experiment")
    parser.add_argument("result_json", help="matching experiment JSON")
    parser.add_argument("--dataset", required=True)
    parser.add_argument(
        "--victim-mode",
        choices=["first-benign", "immediate-parent", "chain-root"],
        default="first-benign",
    )
    parser.add_argument("--out", default="experiments/results/victim-level.md")
    args = parser.parse_args()

    pred = pd.read_csv(args.predictions)
    instances = pd.read_parquet(
        f"data/clean/{args.dataset}_anomaly_instances.parquet"
    ).set_index("instance")

    malicious = [int(i) for i in instances.index[instances["label"] == 1]]
    victims = _victims(malicious, instances, args.victim_mode)
    children = _children(instances)

    # Benign test rows from the benign trace.
    benign = pred[(pred["split"] == "benign") & (pred["label"] == 0)].copy()
    # Anomaly-trace negatives: label 0, not a victim, no malicious descendant.
    anomaly = pred[(pred["split"] == "anomaly") & (pred["label"] == 0)].copy()
    tainted: set[int] = set()
    for instance in malicious:
        tainted.update(_descendants(instance, children, depth=2))
    anomaly = anomaly[
        (~anomaly["instance"].isin(victims))
        & (~anomaly["instance"].isin(tainted))
        & (~anomaly["instance"].isin(malicious))
    ]

    positives = pred[(pred["split"] == "anomaly") & (pred["instance"].isin(victims))].copy()
    if positives.empty:
        raise RuntimeError("no victim instances found in predictions")

    test = pd.concat([benign, anomaly], ignore_index=True)
    test["label"] = 0
    eval_frame = pd.concat([positives, test], ignore_index=True)
    eval_frame["label"] = [1] * len(positives) + [0] * len(test)

    decisions = {method: eval_frame[method].astype(int) for method in DECISION_METHODS}
    frequency = _frequency_decisions(eval_frame, Path(args.result_json))
    if frequency is not None:
        decisions["frequency_score"] = frequency

    rng = np.random.default_rng(SEED)
    positive_positions = np.flatnonzero(eval_frame["label"].to_numpy() == 1)
    negative_positions = np.flatnonzero(eval_frame["label"].to_numpy() == 0)
    sample_size = min(len(positive_positions), len(negative_positions))
    sampled_negatives = rng.choice(negative_positions, size=sample_size, replace=False)
    balanced = np.concatenate([positive_positions, sampled_negatives])

    lines = [
        "# Victim-level evaluation (post-hoc)",
        "",
        f"- Dataset: **{args.dataset}**; victim mode: `{args.victim_mode}`.",
        f"- Malicious attack-process instances: {len(malicious)}; unique victims: {len(victims)}.",
        f"- Benign test negatives: {len(benign)}; anomaly-trace clean negatives: {len(anomaly)}; total negatives: {len(test)}.",
        "- Positives are the victim instances whose graphs were already selected and scored in the attack-process run.",
        "- This is a post-hoc approximation: path selection/embedding were not retrained for victim unit; depth-2 graph expansion may omit deep descendants.",
        "",
        "## Full test set",
        "",
        "| Method | P | R | F1 | FPR | TP/FP/TN/FN |",
        "|---|---:|---:|---:|---:|---|",
    ]
    labels = eval_frame["label"].to_numpy()
    for method, decision in decisions.items():
        metrics = binary_metrics(labels, decision.to_numpy())
        lines.append(
            f"| {method} | {metrics['precision']:.3f} | {metrics['recall']:.3f} | "
            f"{metrics['f1']:.3f} | {metrics['fpr']:.3f} | "
            f"{metrics['tp']}/{metrics['fp']}/{metrics['tn']}/{metrics['fn']} |"
        )
    lines += [
        "",
        "## Balanced sample",
        "",
        "| Method | P | R | F1 | FPR | TP/FP/TN/FN |",
        "|---|---:|---:|---:|---:|---|",
    ]
    balanced_labels = labels[balanced]
    for method, decision in decisions.items():
        metrics = binary_metrics(balanced_labels, decision.to_numpy()[balanced])
        lines.append(
            f"| {method} | {metrics['precision']:.3f} | {metrics['recall']:.3f} | "
            f"{metrics['f1']:.3f} | {metrics['fpr']:.3f} | "
            f"{metrics['tp']}/{metrics['fp']}/{metrics['tn']}/{metrics['fn']} |"
        )
    lines += [
        "",
        "> Victim-level numbers are lower/less stable than attack-process numbers, especially on WS12 where only a handful of benign ancestors exist. Use this as a starting point for a full victim-mode pipeline (retrain path selection/embedding on victim instances).",
        "",
    ]
    out = Path(args.out)
    out.write_text("\n".join(lines))
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
