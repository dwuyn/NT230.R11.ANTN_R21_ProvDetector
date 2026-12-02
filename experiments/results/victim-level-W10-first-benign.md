# Victim-level evaluation (post-hoc)

- Dataset: **W10**; victim mode: `first-benign`.
- Malicious attack-process instances: 136; unique victims: 56.
- Benign test negatives: 926; anomaly-trace clean negatives: 1763; total negatives: 2689.
- Positives are the victim instances whose graphs were already selected and scored in the attack-process run.
- This is a post-hoc approximation: path selection/embedding were not retrained for victim unit; depth-2 graph expansion may omit deep descendants.

## Full test set

| Method | P | R | F1 | FPR | TP/FP/TN/FN |
|---|---:|---:|---:|---:|---|
| provdetector | 0.123 | 0.411 | 0.189 | 0.061 | 23/164/2525/33 |
| rule | 0.000 | 0.000 | 0.000 | 0.000 | 0/0/2689/56 |
| whitelist | 0.000 | 0.000 | 0.000 | 0.000 | 0/0/2689/56 |
| anomaly_score | 0.108 | 1.000 | 0.195 | 0.171 | 56/461/2228/0 |
| frequency_score | 0.097 | 0.946 | 0.176 | 0.184 | 53/494/2195/3 |

## Balanced sample

| Method | P | R | F1 | FPR | TP/FP/TN/FN |
|---|---:|---:|---:|---:|---|
| provdetector | 0.852 | 0.411 | 0.554 | 0.071 | 23/4/52/33 |
| rule | 0.000 | 0.000 | 0.000 | 0.000 | 0/0/56/56 |
| whitelist | 0.000 | 0.000 | 0.000 | 0.000 | 0/0/56/56 |
| anomaly_score | 0.875 | 1.000 | 0.933 | 0.143 | 56/8/48/0 |
| frequency_score | 0.841 | 0.946 | 0.891 | 0.179 | 53/10/46/3 |

> Victim-level numbers are lower/less stable than attack-process numbers, especially on WS12 where only a handful of benign ancestors exist. Use this as a starting point for a full victim-mode pipeline (retrain path selection/embedding on victim instances).
