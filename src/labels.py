"""Instance-level victim labels from process parent chains.

The PKU traces label the attack process (`is_warn`), not the victim program.
These helpers derive victim candidates by walking the parent chain.  They are
used by the post-hoc victim evaluation and the victim-mode depth experiment.
"""
from __future__ import annotations

from collections import defaultdict

import pandas as pd


def children(instances: pd.DataFrame) -> dict[int, list[int]]:
    result: dict[int, list[int]] = defaultdict(list)
    for child, parent in instances["parent"].items():
        if int(parent) >= 0:
            result[int(parent)].append(int(child))
    return result


def descendants(
    instance: int,
    children_map: dict[int, list[int]],
    depth: int = 2,
) -> set[int]:
    result: set[int] = set()
    frontier = [int(instance)]
    for _ in range(depth):
        next_frontier: list[int] = []
        for parent in frontier:
            for child in children_map.get(parent, []):
                result.add(child)
                next_frontier.append(child)
        frontier = next_frontier
    return result


def first_benign(instance: int, instances: pd.DataFrame) -> int | None:
    """First ancestor with label 0 (the first non-attack process)."""
    current = int(instance)
    for _ in range(32):
        parent = int(instances.loc[current, "parent"])
        if parent < 0 or parent not in instances.index:
            return None
        current = parent
        if int(instances.loc[current, "label"]) == 0:
            return current
    return None


def chain_root(instance: int, instances: pd.DataFrame) -> int:
    """Top of the spawn chain (stops at no parent or an unknown parent name)."""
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


def victim_ids(instances: pd.DataFrame, mode: str = "first-benign") -> set[int]:
    malicious = [int(i) for i in instances.index[instances["label"] == 1]]
    result: set[int] = set()
    for instance in malicious:
        if mode == "immediate-parent":
            parent = int(instances.loc[instance, "parent"])
            if parent >= 0 and parent in instances.index:
                result.add(parent)
        elif mode == "first-benign":
            victim = first_benign(instance, instances)
            if victim is not None:
                result.add(victim)
        elif mode == "chain-root":
            result.add(chain_root(instance, instances))
        else:
            raise ValueError(f"unknown victim mode: {mode}")
    return result


def clean_negative_ids(
    instances: pd.DataFrame,
    victims: set[int],
    depth: int = 2,
) -> set[int]:
    """Benign instances whose depth-D graph contains no malicious process.

    This excludes both descendants of malicious processes and ancestors whose
    graph reaches a malicious descendant; otherwise an ancestor of a victim
    could be counted as a clean negative while its graph contains the attack.
    """
    children_map = children(instances)
    malicious = {int(i) for i in instances.index[instances["label"] == 1]}
    tainted: set[int] = set(malicious)
    for candidate in instances.index:
        if descendants(int(candidate), children_map, depth=depth) & malicious:
            tainted.add(int(candidate))
    for instance in malicious:
        tainted.update(descendants(instance, children_map, depth=depth))
    return {
        int(i)
        for i in instances.index
        if int(instances.loc[i, "label"]) == 0
        and int(i) not in victims
        and int(i) not in tainted
    }
