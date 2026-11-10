import pandas as pd

from experiments.victim_eval import _chain_root, _first_benign, _victims


def _instances() -> pd.DataFrame:
    return pd.DataFrame(
        {
            "parent": [-1, 0, 1, 0],
            "label": [0, 0, 1, 0],
            "name": ["root", "victim", "malicious", "other"],
        },
        index=[0, 1, 2, 3],
    )


def test_first_benign_stops_at_non_attack_ancestor():
    instances = _instances()
    assert _first_benign(2, instances) == 1


def test_chain_root_reaches_top_ancestor():
    instances = _instances()
    assert _chain_root(2, instances) == 0
    assert _victims([2], instances, "chain-root") == {0}
    assert _victims([2], instances, "immediate-parent") == {1}
    assert _victims([2], instances, "first-benign") == {1}
