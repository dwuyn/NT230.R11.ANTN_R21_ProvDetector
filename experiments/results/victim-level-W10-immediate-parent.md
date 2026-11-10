# Victim-level evaluation (post-hoc)

- Dataset: **W10**; victim mode: `immediate-parent`.
- Malicious attack-process instances: 136; unique victims: 77.
- Benign test negatives: 926; anomaly-trace clean negatives: 1766; total negatives: 2692.
- Positives are the victim instances whose graphs were already selected and scored in the attack-process run.
- This is a post-hoc approximation: path selection/embedding were not retrained for victim unit; depth-2 graph expansion may omit deep descendants.

## Full test set

| Method | P | R | F1 | FPR | TP/FP/TN/FN |
|---|---:|---:|---:|---:|---|
| provdetector | 0.196 | 0.519 | 0.285 | 0.061 | 40/164/2528/37 |
| rule | 0.000 | 0.000 | 0.000 | 0.000 | 0/0/2692/77 |
| whitelist | 0.000 | 0.000 | 0.000 | 0.000 | 0/0/2692/77 |
| anomaly_score | 0.142 | 1.000 | 0.249 | 0.172 | 77/464/2228/0 |
| frequency_score | 0.130 | 0.961 | 0.228 | 0.185 | 74/497/2195/3 |

## Balanced sample

| Method | P | R | F1 | FPR | TP/FP/TN/FN |
|---|---:|---:|---:|---:|---|
| provdetector | 0.870 | 0.519 | 0.650 | 0.078 | 40/6/71/37 |
| rule | 0.000 | 0.000 | 0.000 | 0.000 | 0/0/77/77 |
| whitelist | 0.000 | 0.000 | 0.000 | 0.000 | 0/0/77/77 |
| anomaly_score | 0.856 | 1.000 | 0.922 | 0.169 | 77/13/64/0 |
| frequency_score | 0.881 | 0.961 | 0.919 | 0.130 | 74/10/67/3 |

> Victim-level numbers are lower/less stable than attack-process numbers, especially on WS12 where only a handful of benign ancestors exist. Use this as a starting point for a full victim-mode pipeline (retrain path selection/embedding on victim instances).
