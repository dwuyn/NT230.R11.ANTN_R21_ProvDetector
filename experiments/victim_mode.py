"""End-to-end victim-mode experiment with configurable graph depth.

Unlike the post-hoc relabeling in `victim_eval.py`, this script selects paths,
trains Doc2Vec and fits LOF for victim-unit evaluation.  Benign train/val/test
paths are rebuilt at the same graph depth so the embedding and calibration are
consistent with the victim graphs.

Instance-level only: path-level metrics would require re-labeling paths by
victim rather than by attack process and are left out deliberately.
"""
from __future__ import annotations

import argparse
import json
import pickle
from pathlib import Path

import numpy as np
import yaml
from sklearn.metrics import average_precision_score, roc_auc_score
from tqdm import tqdm

from src.detect.detectors import NoveltyDetector
from src.detect.lof import aggregate_instances, path_threshold
from src.embed.doc2vec import PathEncoder
from src.experiment import _split
from src.graph.build import FrequencyDB, Trace
from src.ingest.schema import Scenario
from src.labels import clean_negative_ids, victim_ids
from src.select.paths import SelectedPath, select_paths
from src.util.metrics import binary_metrics

OFFSET = 1_000_000


def _paths_with_cache(
    trace: Trace,
    instances: list[int],
    db: FrequencyDB,
    k: int,
    max_len: int,
    depth: int,
    cache_path: Path,
    desc: str,
) -> dict[int, list[SelectedPath]]:
    if cache_path.exists():
        with cache_path.open("rb") as handle:
            cached = pickle.load(handle)
        if set(cached) == set(instances):
            return cached
    result: dict[int, list[SelectedPath]] = {}
    for instance in tqdm(instances, desc=desc, unit="inst", leave=False):
        result[int(instance)] = select_paths(
            trace, int(instance), db, k=k, max_len=max_len, depth=depth
        )
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    with cache_path.open("wb") as handle:
        pickle.dump(result, handle, protocol=pickle.HIGHEST_PROTOCOL)
    return result


def _flatten(paths_by_instance: dict[int, list[SelectedPath]]) -> tuple[list[list[str]], list[int]]:
    sentences: list[list[str]] = []
    instances: list[int] = []
    for instance, paths in paths_by_instance.items():
        for path in paths:
            sentences.append(list(path.tokens))
            instances.append(int(instance))
    return sentences, instances


def _group_scores(instances: list[int], scores: np.ndarray) -> dict[int, np.ndarray]:
    grouped: dict[int, list[float]] = {}
    for instance, score in zip(instances, scores):
        grouped.setdefault(int(instance), []).append(float(score))
    return {instance: np.asarray(values) for instance, values in grouped.items()}


def _summarize(
    test_instances: list[int],
    labels: dict[int, int],
    decisions: dict[int, int],
    balanced: list[int],
) -> dict:
    return {
        "full": binary_metrics(
            [labels[i] for i in test_instances],
            [decisions.get(i, 0) for i in test_instances],
        ),
        "balanced": binary_metrics(
            [labels[i] for i in balanced],
            [decisions.get(i, 0) for i in balanced],
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default="config.yaml")
    parser.add_argument("--dataset", default="W10")
    parser.add_argument("--depth", type=int, default=5)
    parser.add_argument("--seed", type=int, default=20261025)
    parser.add_argument("--k", type=int, default=20)
    parser.add_argument("--max-len", type=int, default=5)
    parser.add_argument(
        "--victim-mode",
        choices=["first-benign", "immediate-parent", "chain-root"],
        default="first-benign",
    )
    parser.add_argument("--out", default="experiments/results")
    args = parser.parse_args()

    config = yaml.safe_load(Path(args.config).read_text())
    data_dir = Path(config["paths"]["clean"])
    cache_dir = Path(args.out) / "cache"
    train_trace = Trace.load(data_dir, args.dataset, Scenario.BENIGN)
    test_benign = Trace.load(data_dir, args.dataset, Scenario.BENIGN)
    test_anomaly = Trace.load(data_dir, args.dataset, Scenario.ANOMALY)
    rng = np.random.default_rng(args.seed)

    train_ids = [i for i in train_trace.instance_ids if len(train_trace.own_events(i).get("ts", []))]
    split = _split(train_ids, rng, config["split"]["train_ratio"], 0.15, trace=train_trace)
    benign_test_ids = split["test"]
    db = FrequencyDB.build(train_trace, split["train"])

    victims = victim_ids(test_anomaly.instances, args.victim_mode)
    clean_negatives = clean_negative_ids(test_anomaly.instances, victims, depth=args.depth)
    eval_anomaly_ids = sorted(victims | clean_negatives)
    if not victims:
        raise RuntimeError("no victim instances found")

    tag = (
        f"victim_{args.dataset}_d{args.depth}_k{args.k}_L{args.max_len}_"
        f"{args.victim_mode}_seed{args.seed}"
    )
    train_paths = _paths_with_cache(
        train_trace, split["train"], db, args.k, args.max_len, args.depth,
        cache_dir / f"{tag}_train.pkl", "train paths",
    )
    val_paths = _paths_with_cache(
        train_trace, split["val"], db, args.k, args.max_len, args.depth,
        cache_dir / f"{tag}_val.pkl", "val paths",
    )
    benign_paths = _paths_with_cache(
        test_benign, benign_test_ids, db, args.k, args.max_len, args.depth,
        cache_dir / f"{tag}_benign.pkl", "benign test paths",
    )
    anomaly_paths = _paths_with_cache(
        test_anomaly, eval_anomaly_ids, db, args.k, args.max_len, args.depth,
        cache_dir / f"{tag}_anomaly.pkl", "victim/negative paths",
    )

    train_sentences, _ = _flatten(train_paths)
    if len(train_sentences) < 2:
        raise RuntimeError("not enough training paths")
    encoder = PathEncoder(
        vector_size=config["params"]["doc2vec"]["vector_size"],
        dm=config["params"]["doc2vec"]["dm"],
        window=config["params"]["doc2vec"]["window"],
        epochs=config["params"]["doc2vec"]["epochs"],
        seed=args.seed,
    ).fit(train_sentences)
    train_vectors = encoder.transform(train_sentences)
    detector = NoveltyDetector(
        kind="lof",
        n_neighbors=config["params"]["lof"]["n_neighbors"],
        seed=args.seed,
    ).fit(train_vectors)

    def score_paths(paths_by_instance: dict[int, list[SelectedPath]]) -> tuple[np.ndarray, np.ndarray]:
        sentences, instances = _flatten(paths_by_instance)
        vectors = encoder.transform(sentences) if sentences else np.zeros((0, 100))
        return detector.score(vectors), np.asarray(instances)

    val_scores, val_instances = score_paths(val_paths)
    val_grouped = _group_scores(list(val_instances), val_scores)
    primary_t = int(config["params"]["threshold_t"])
    grid = [0.001, 0.002, 0.005, 0.01, 0.02, 0.03, 0.05, 0.08, 0.10]
    threshold, threshold_quantile, calibrated_fpr = path_threshold(val_scores, grid[-1]), grid[-1], 1.0
    for quantile in [grid[-1]] + list(reversed(grid[:-1])):
        candidate = path_threshold(val_scores, quantile)
        decisions = aggregate_instances(val_grouped, candidate, t=primary_t)
        fpr = float(np.mean([decisions.get(int(i), 0) for i in split["val"]])) if split["val"] else 0.0
        if fpr <= 0.05:
            threshold, threshold_quantile, calibrated_fpr = candidate, quantile, fpr
            break

    benign_scores, benign_instances = score_paths(benign_paths)
    anomaly_scores, anomaly_instances = score_paths(anomaly_paths)
    scores_by_instance = _group_scores(list(benign_instances), benign_scores)
    scores_by_instance.update(
        _group_scores([int(i) + OFFSET for i in anomaly_instances], anomaly_scores)
    )

    labels: dict[int, int] = {int(i): 0 for i in benign_test_ids}
    labels.update({int(i) + OFFSET: 1 for i in victims})
    labels.update({int(i) + OFFSET: 0 for i in clean_negatives})
    test_instances = list(map(int, benign_test_ids)) + [int(i) + OFFSET for i in eval_anomaly_ids]

    decisions = aggregate_instances(scores_by_instance, threshold, t=primary_t)
    for instance in test_instances:
        decisions.setdefault(instance, 0)

    positives = [i for i in test_instances if labels[i] == 1]
    negatives = [i for i in test_instances if labels[i] == 0]
    balanced = positives + list(
        rng.choice(negatives, size=min(len(negatives), len(positives)), replace=False)
    )

    # Anomaly-score baseline: rarest selected path per instance.
    val_min_log = {
        int(instance): float(min(path.log_rarity for path in paths))
        for instance, paths in val_paths.items()
        if paths
    }
    anomaly_threshold = float(np.quantile(list(val_min_log.values()), 0.05)) if val_min_log else float("-inf")
    min_log: dict[int, float] = {}
    for instance, paths in benign_paths.items():
        if paths:
            min_log[int(instance)] = float(min(path.log_rarity for path in paths))
    for instance, paths in anomaly_paths.items():
        if paths:
            min_log[int(instance) + OFFSET] = float(min(path.log_rarity for path in paths))
    anomaly_decisions = {i: int(min_log.get(i, 0.0) < anomaly_threshold) for i in test_instances}

    t_sweep = {}
    for t in (1, 2, 3, 4, 5):
        sweep = aggregate_instances(scores_by_instance, threshold, t=t)
        for instance in test_instances:
            sweep.setdefault(instance, 0)
        t_sweep[t] = _summarize(test_instances, labels, sweep, balanced)

    lof_scores = {
        i: float(np.sum(scores_by_instance.get(i, np.array([])) < threshold))
        for i in test_instances
    }
    y_true = [labels[i] for i in test_instances]
    rankings = {}
    if len(set(y_true)) > 1:
        rankings["provdetector"] = {
            "auroc": float(roc_auc_score(y_true, [lof_scores[i] for i in test_instances])),
            "auprc": float(average_precision_score(y_true, [lof_scores[i] for i in test_instances])),
        }
        anomaly_ranking = [-min_log.get(i, 1e9) for i in test_instances]
        rankings["anomaly_score"] = {
            "auroc": float(roc_auc_score(y_true, anomaly_ranking)),
            "auprc": float(average_precision_score(y_true, anomaly_ranking)),
        }

    results = {
        "config": {
            "dataset": args.dataset,
            "depth": args.depth,
            "seed": args.seed,
            "k": args.k,
            "max_len": args.max_len,
            "victim_mode": args.victim_mode,
            "victims": len(victims),
            "clean_negatives": len(clean_negatives),
            "test_instances": len(test_instances),
            "threshold_quantile": threshold_quantile,
            "calibrated_val_fpr": calibrated_fpr,
            "primary_t": primary_t,
        },
        "methods": {
            "provdetector": _summarize(test_instances, labels, decisions, balanced),
            "anomaly_score": _summarize(test_instances, labels, anomaly_decisions, balanced),
        },
        "instance_ranking": rankings,
        "t_sweep": t_sweep,
        "coverage": {
            "train_paths": len(train_sentences),
            "benign_test_paths": len(benign_scores),
            "anomaly_paths": len(anomaly_scores),
        },
    }

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / f"victim-mode-{args.dataset}-d{args.depth}-seed{args.seed}.json"
    json_path.write_text(json.dumps(results, indent=2))
    print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
