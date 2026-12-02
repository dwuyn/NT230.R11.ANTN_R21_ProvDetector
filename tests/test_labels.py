import pandas as pd

from src.labels import clean_negative_ids, first_benign, victim_ids


def _instances() -> pd.DataFrame:
    return pd.DataFrame(
        {
            "parent": [-1, 0, 1, 0, 2],
            "label": [0, 0, 1, 0, 0],
            "name": ["root", "victim", "malicious", "other", "child"],
        },
        index=[0, 1, 2, 3, 4],
    )


def test_first_benign_and_victim_modes():
    instances = _instances()
    assert first_benign(2, instances) == 1
    assert victim_ids(instances, "first-benign") == {1}
    assert victim_ids(instances, "immediate-parent") == {1}
    assert victim_ids(instances, "chain-root") == {0}


def test_clean_negatives_exclude_tainted_descendants():
    instances = _instances()
    assert clean_negative_ids(instances, {1}, depth=2) == {3}
