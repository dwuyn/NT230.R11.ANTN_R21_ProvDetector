# Victim-level evaluation (post-hoc)

- Dataset: **WS12**; victim mode: `chain-root`.
- Malicious attack-process instances: 43; unique victims: 5.
- Benign test negatives: 754; anomaly-trace clean negatives: 3109; total negatives: 3863.
- Positives are the victim instances whose graphs were already selected and scored in the attack-process run.
- This is a post-hoc approximation: path selection/embedding were not retrained for victim unit; depth-2 graph expansion may omit deep descendants.

## Full test set

| Method | P | R | F1 | FPR | TP/FP/TN/FN |
|---|---:|---:|---:|---:|---|
| provdetector | 0.008 | 1.000 | 0.016 | 0.161 | 5/621/3242/0 |
| rule | 0.000 | 0.000 | 0.000 | 0.000 | 0/0/3863/5 |
| whitelist | 0.007 | 1.000 | 0.013 | 0.189 | 5/732/3131/0 |
| anomaly_score | 0.007 | 1.000 | 0.013 | 0.192 | 5/741/3122/0 |
| frequency_score | 0.007 | 1.000 | 0.013 | 0.189 | 5/732/3131/0 |

## Balanced sample

| Method | P | R | F1 | FPR | TP/FP/TN/FN |
|---|---:|---:|---:|---:|---|
| provdetector | 0.833 | 1.000 | 0.909 | 0.200 | 5/1/4/0 |
| rule | 0.000 | 0.000 | 0.000 | 0.000 | 0/0/5/5 |
| whitelist | 0.833 | 1.000 | 0.909 | 0.200 | 5/1/4/0 |
| anomaly_score | 0.833 | 1.000 | 0.909 | 0.200 | 5/1/4/0 |
| frequency_score | 0.833 | 1.000 | 0.909 | 0.200 | 5/1/4/0 |

> Victim-level numbers are lower/less stable than attack-process numbers, especially on WS12 where only a handful of benign ancestors exist. Use this as a starting point for a full victim-mode pipeline (retrain path selection/embedding on victim instances).
