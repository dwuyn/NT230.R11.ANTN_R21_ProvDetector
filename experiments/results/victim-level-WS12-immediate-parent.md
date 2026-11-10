# Victim-level evaluation (post-hoc)

- Dataset: **WS12**; victim mode: `immediate-parent`.
- Malicious attack-process instances: 43; unique victims: 17.
- Benign test negatives: 754; anomaly-trace clean negatives: 3109; total negatives: 3863.
- Positives are the victim instances whose graphs were already selected and scored in the attack-process run.
- This is a post-hoc approximation: path selection/embedding were not retrained for victim unit; depth-2 graph expansion may omit deep descendants.

## Full test set

| Method | P | R | F1 | FPR | TP/FP/TN/FN |
|---|---:|---:|---:|---:|---|
| provdetector | 0.027 | 1.000 | 0.052 | 0.161 | 17/621/3242/0 |
| rule | 0.000 | 0.000 | 0.000 | 0.000 | 0/0/3863/17 |
| whitelist | 0.023 | 1.000 | 0.044 | 0.189 | 17/732/3131/0 |
| anomaly_score | 0.022 | 1.000 | 0.044 | 0.192 | 17/741/3122/0 |
| frequency_score | 0.023 | 1.000 | 0.044 | 0.189 | 17/732/3131/0 |

## Balanced sample

| Method | P | R | F1 | FPR | TP/FP/TN/FN |
|---|---:|---:|---:|---:|---|
| provdetector | 0.810 | 1.000 | 0.895 | 0.235 | 17/4/13/0 |
| rule | 0.000 | 0.000 | 0.000 | 0.000 | 0/0/17/17 |
| whitelist | 0.773 | 1.000 | 0.872 | 0.294 | 17/5/12/0 |
| anomaly_score | 0.773 | 1.000 | 0.872 | 0.294 | 17/5/12/0 |
| frequency_score | 0.773 | 1.000 | 0.872 | 0.294 | 17/5/12/0 |

> Victim-level numbers are lower/less stable than attack-process numbers, especially on WS12 where only a handful of benign ancestors exist. Use this as a starting point for a full victim-mode pipeline (retrain path selection/embedding on victim instances).
