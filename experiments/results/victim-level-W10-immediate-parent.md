# Victim-level evaluation (post-hoc)

- Dataset: **W10**; victim mode: `immediate-parent`.
- Malicious attack-process instances: 136; unique victims: 77.
- Benign test negatives: 926; anomaly-trace clean negatives: 1763; total negatives: 2689.
- Positives are the victim instances whose graphs were already selected and scored in the attack-process run.
- This is a post-hoc approximation: path selection/embedding were not retrained for victim unit; depth-2 graph expansion may omit deep descendants.

## Full test set

| Method | P | R | F1 | FPR | TP/FP/TN/FN |
|---|---:|---:|---:|---:|---|
| provdetector | 0.196 | 0.519 | 0.285 | 0.061 | 40/164/2525/37 |
| rule | 0.000 | 0.000 | 0.000 | 0.000 | 0/0/2689/77 |
| whitelist | 0.000 | 0.000 | 0.000 | 0.000 | 0/0/2689/77 |
| anomaly_score | 0.143 | 1.000 | 0.250 | 0.171 | 77/461/2228/0 |
| frequency_score | 0.130 | 0.961 | 0.229 | 0.184 | 74/494/2195/3 |

## Balanced sample

| Method | P | R | F1 | FPR | TP/FP/TN/FN |
|---|---:|---:|---:|---:|---|
| provdetector | 0.870 | 0.519 | 0.650 | 0.078 | 40/6/71/37 |
| rule | 0.000 | 0.000 | 0.000 | 0.000 | 0/0/77/77 |
| whitelist | 0.000 | 0.000 | 0.000 | 0.000 | 0/0/77/77 |
| anomaly_score | 0.875 | 1.000 | 0.933 | 0.143 | 77/11/66/0 |
| frequency_score | 0.851 | 0.961 | 0.902 | 0.169 | 74/13/64/3 |

> Victim-level numbers are lower/less stable than attack-process numbers, especially on WS12 where only a handful of benign ancestors exist. Use this as a starting point for a full victim-mode pipeline (retrain path selection/embedding on victim instances).
