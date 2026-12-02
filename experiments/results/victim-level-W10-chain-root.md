# Victim-level evaluation (post-hoc)

- Dataset: **W10**; victim mode: `chain-root`.
- Malicious attack-process instances: 136; unique victims: 46.
- Benign test negatives: 926; anomaly-trace clean negatives: 1762; total negatives: 2688.
- Positives are the victim instances whose graphs were already selected and scored in the attack-process run.
- This is a post-hoc approximation: path selection/embedding were not retrained for victim unit; depth-2 graph expansion may omit deep descendants.

## Full test set

| Method | P | R | F1 | FPR | TP/FP/TN/FN |
|---|---:|---:|---:|---:|---|
| provdetector | 0.155 | 0.652 | 0.251 | 0.061 | 30/163/2525/16 |
| rule | 0.000 | 0.000 | 0.000 | 0.000 | 0/0/2688/46 |
| whitelist | 0.000 | 0.000 | 0.000 | 0.000 | 0/0/2688/46 |
| anomaly_score | 0.089 | 0.978 | 0.163 | 0.171 | 45/460/2228/1 |
| frequency_score | 0.084 | 0.978 | 0.154 | 0.183 | 45/493/2195/1 |

## Balanced sample

| Method | P | R | F1 | FPR | TP/FP/TN/FN |
|---|---:|---:|---:|---:|---|
| provdetector | 0.882 | 0.652 | 0.750 | 0.087 | 30/4/42/16 |
| rule | 0.000 | 0.000 | 0.000 | 0.000 | 0/0/46/46 |
| whitelist | 0.000 | 0.000 | 0.000 | 0.000 | 0/0/46/46 |
| anomaly_score | 0.804 | 0.978 | 0.882 | 0.239 | 45/11/35/1 |
| frequency_score | 0.804 | 0.978 | 0.882 | 0.239 | 45/11/35/1 |

> Victim-level numbers are lower/less stable than attack-process numbers, especially on WS12 where only a handful of benign ancestors exist. Use this as a starting point for a full victim-mode pipeline (retrain path selection/embedding on victim instances).
