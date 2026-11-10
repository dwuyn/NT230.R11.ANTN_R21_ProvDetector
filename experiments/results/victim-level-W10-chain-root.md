# Victim-level evaluation (post-hoc)

- Dataset: **W10**; victim mode: `chain-root`.
- Malicious attack-process instances: 136; unique victims: 46.
- Benign test negatives: 926; anomaly-trace clean negatives: 1798; total negatives: 2724.
- Positives are the victim instances whose graphs were already selected and scored in the attack-process run.
- This is a post-hoc approximation: path selection/embedding were not retrained for victim unit; depth-2 graph expansion may omit deep descendants.

## Full test set

| Method | P | R | F1 | FPR | TP/FP/TN/FN |
|---|---:|---:|---:|---:|---|
| provdetector | 0.145 | 0.652 | 0.237 | 0.065 | 30/177/2547/16 |
| rule | 0.000 | 0.000 | 0.000 | 0.000 | 0/0/2724/46 |
| whitelist | 0.000 | 0.000 | 0.000 | 0.000 | 0/0/2724/46 |
| anomaly_score | 0.083 | 0.978 | 0.153 | 0.182 | 45/496/2228/1 |
| frequency_score | 0.079 | 0.978 | 0.146 | 0.193 | 45/526/2198/1 |

## Balanced sample

| Method | P | R | F1 | FPR | TP/FP/TN/FN |
|---|---:|---:|---:|---:|---|
| provdetector | 0.909 | 0.652 | 0.759 | 0.065 | 30/3/43/16 |
| rule | 0.000 | 0.000 | 0.000 | 0.000 | 0/0/46/46 |
| whitelist | 0.000 | 0.000 | 0.000 | 0.000 | 0/0/46/46 |
| anomaly_score | 0.833 | 0.978 | 0.900 | 0.196 | 45/9/37/1 |
| frequency_score | 0.849 | 0.978 | 0.909 | 0.174 | 45/8/38/1 |

> Victim-level numbers are lower/less stable than attack-process numbers, especially on WS12 where only a handful of benign ancestors exist. Use this as a starting point for a full victim-mode pipeline (retrain path selection/embedding on victim instances).
