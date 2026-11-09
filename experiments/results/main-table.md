# R21 main results

Method reproduction on PKU-ASAL Simulated-Data; **not** a reproduction of the paper's private-enterprise F1=0.974.

> `frequency_score` is the continuous frequency-only baseline used because the
> binary whitelist degenerates on file-heavy traces (see `docs/limitations.md`).
> Seed variance (5 seeds, WS12): `seed-variance.md` — ProvDetector F1
> 0.931 ± 0.015 (95% CI [0.912, 0.950]), frequency-only 0.915 ± 0.021
> (95% CI [0.890, 0.941]).

## Reference numbers from the paper (different dataset — not comparable)

| Paper result (enterprise private data) | Value |
|---|---|
| Path-level P / R / F1 | 0.959 / 0.991 / 0.974 |
| Graph-level t=3 P / R / F1 | 0.957 / 1.000 / 0.978 |
| Blacklist baseline F1 | 0.07 |
| Whitelist baseline F1 at p=3% | 0.78 |
| Anomaly-score baseline F1 | 0.50 |
| graph2vec baseline F1 | 0.601 |
| PathNodesAveraging F1 | 0.924 |
| OCSVM / IsolationForest / RobustCovariance F1 | 0.739 / 0.627 / 0.558 |

The paper's benign/malicious traces are not public, so the table below is a
**method reproduction**, not a numeric reproduction. Our dataset is simulated,
smaller, and has a different label granularity (attack process vs victim
program).


## Train `WS12` → test `WS12` (seed 20261025, K=20, t=3)

Coverage: train paths 13516, anomaly instances with paths 3176/3176; benign test with paths 754/754.


### Instance level (balanced test set)

| Method | P | R | F1 | FPR | TP/FP/TN/FN |
|---|---|---|---|---|---|
| provdetector | 0.843 | 1.000 | 0.915 | 0.186 | 43/8/35/0 |
| rule_heuristic | 0.000 | 0.000 | 0.000 | 0.000 | 0/0/43/43 |
| whitelist | 0.768 | 1.000 | 0.869 | 0.302 | 43/13/30/0 |
| anomaly_score | 0.768 | 1.000 | 0.869 | 0.302 | 43/13/30/0 |
| frequency_score | 0.878 | 1.000 | 0.935 | 0.140 | 43/6/37/0 |

### Instance level (full test set)

| Method | P | R | F1 | FPR | TP/FP/TN/FN |
|---|---|---|---|---|---|
| provdetector | 0.063 | 1.000 | 0.118 | 0.165 | 43/642/3245/0 |
| rule_heuristic | 0.000 | 0.000 | 0.000 | 0.000 | 0/0/3887/43 |
| whitelist | 0.054 | 1.000 | 0.102 | 0.194 | 43/756/3131/0 |
| anomaly_score | 0.053 | 1.000 | 0.101 | 0.197 | 43/765/3122/0 |
| frequency_score | 0.054 | 1.000 | 0.102 | 0.194 | 43/756/3131/0 |

Path level (LOF threshold 0.5000): P=0.075 R=0.985 F1=0.140 (TP/FP/FN 606/7449/9).

Path level (balanced): P=0.727 R=0.985 F1=0.837 FPR=0.369; path AUROC=0.831, AUPRC=0.094.


### Ranking (full test set)

| Method | AUROC | AUPRC |
|---|---|---|
| provdetector | 0.942 | 0.101 |
| whitelist | 0.903 | 0.054 |
| anomaly_score | 0.954 | 0.130 |
| frequency_score | 0.950 | 0.114 |

LOF calibration: quantile 0.1, benign-val instance FPR 0.028; whitelist support 0.03 fraction threshold 0.076.


### t sweep (ProvDetector, full test)

| t | P | R | F1 | FPR |
|---|---|---|---|---|
| 1 | 0.057 | 1.000 | 0.107 | 0.185 |
| 2 | 0.058 | 1.000 | 0.110 | 0.179 |
| 3 | 0.063 | 1.000 | 0.118 | 0.165 |
| 4 | 0.067 | 1.000 | 0.125 | 0.155 |
| 5 | 0.088 | 1.000 | 0.161 | 0.115 |

Runtime: 150.8s.


## Train `W10` → test `W10` (seed 20261025, K=20, t=3)

Coverage: train paths 58434, anomaly instances with paths 2448/2448; benign test with paths 926/926.


### Instance level (balanced test set)

| Method | P | R | F1 | FPR | TP/FP/TN/FN |
|---|---|---|---|---|---|
| provdetector | 0.794 | 0.765 | 0.779 | 0.199 | 104/27/109/32 |
| rule_heuristic | 0.000 | 0.000 | 0.000 | 0.000 | 0/0/136/136 |
| whitelist | 0.000 | 0.000 | 0.000 | 0.000 | 0/0/136/136 |
| anomaly_score | 0.765 | 0.956 | 0.850 | 0.294 | 130/40/96/6 |
| frequency_score | 0.763 | 0.971 | 0.854 | 0.301 | 132/41/95/4 |

### Instance level (full test set)

| Method | P | R | F1 | FPR | TP/FP/TN/FN |
|---|---|---|---|---|---|
| provdetector | 0.177 | 0.765 | 0.288 | 0.149 | 104/483/2755/32 |
| rule_heuristic | 0.000 | 0.000 | 0.000 | 0.000 | 0/0/3238/136 |
| whitelist | 0.000 | 0.000 | 0.000 | 0.000 | 0/0/3238/136 |
| anomaly_score | 0.132 | 0.956 | 0.232 | 0.263 | 130/853/2385/6 |
| frequency_score | 0.131 | 0.971 | 0.232 | 0.269 | 132/872/2366/4 |

Path level (LOF threshold -11395330.1525): P=0.166 R=0.320 F1=0.219 (TP/FP/FN 731/3670/1554).

Path level (balanced): P=0.795 R=0.320 F1=0.456 FPR=0.083; path AUROC=0.846, AUPRC=0.148.


### Ranking (full test set)

| Method | AUROC | AUPRC |
|---|---|---|
| provdetector | 0.807 | 0.169 |
| whitelist | 0.703 | 0.066 |
| anomaly_score | 0.889 | 0.331 |
| frequency_score | 0.863 | 0.134 |

LOF calibration: quantile 0.02, benign-val instance FPR 0.036; whitelist support 0.03 fraction threshold 1.000.


### t sweep (ProvDetector, full test)

| t | P | R | F1 | FPR |
|---|---|---|---|---|
| 1 | 0.118 | 0.765 | 0.204 | 0.241 |
| 2 | 0.146 | 0.765 | 0.246 | 0.187 |
| 3 | 0.177 | 0.765 | 0.288 | 0.149 |
| 4 | 0.193 | 0.757 | 0.307 | 0.133 |
| 5 | 0.191 | 0.699 | 0.300 | 0.124 |

Runtime: 507.9s.


## Train `W10` → test `WS12` (seed 20261025, K=20, t=3)

Coverage: train paths 58434, anomaly instances with paths 3176/3176; benign test with paths 5023/5023.


### Instance level (balanced test set)

| Method | P | R | F1 | FPR | TP/FP/TN/FN |
|---|---|---|---|---|---|
| provdetector | 0.950 | 0.442 | 0.603 | 0.023 | 19/1/42/24 |
| rule_heuristic | 0.000 | 0.000 | 0.000 | 0.000 | 0/0/43/43 |
| whitelist | 0.000 | 0.000 | 0.000 | 0.000 | 0/0/43/43 |
| anomaly_score | 0.440 | 0.767 | 0.559 | 0.977 | 33/42/1/10 |
| frequency_score | 0.446 | 0.767 | 0.564 | 0.953 | 33/41/2/10 |

### Instance level (full test set)

| Method | P | R | F1 | FPR | TP/FP/TN/FN |
|---|---|---|---|---|---|
| provdetector | 0.036 | 0.442 | 0.067 | 0.062 | 19/503/7653/24 |
| rule_heuristic | 0.000 | 0.000 | 0.000 | 0.000 | 0/0/8156/43 |
| whitelist | 0.000 | 0.000 | 0.000 | 0.000 | 0/0/8156/43 |
| anomaly_score | 0.004 | 0.767 | 0.009 | 0.910 | 33/7426/730/10 |
| frequency_score | 0.004 | 0.767 | 0.009 | 0.932 | 33/7605/551/10 |

Path level (LOF threshold -11395330.1525): P=0.037 R=0.216 F1=0.063 (TP/FP/FN 134/3527/486).

Path level (balanced): P=0.912 R=0.216 F1=0.349 FPR=0.021; path AUROC=0.363, AUPRC=0.014.


### Ranking (full test set)

| Method | AUROC | AUPRC |
|---|---|---|
| provdetector | 0.728 | 0.029 |
| whitelist | 0.509 | 0.005 |
| anomaly_score | 0.559 | 0.037 |
| frequency_score | 0.209 | 0.003 |

LOF calibration: quantile 0.02, benign-val instance FPR 0.036; whitelist support 0.03 fraction threshold 1.000.


### t sweep (ProvDetector, full test)

| t | P | R | F1 | FPR |
|---|---|---|---|---|
| 1 | 0.033 | 0.535 | 0.061 | 0.084 |
| 2 | 0.032 | 0.442 | 0.060 | 0.070 |
| 3 | 0.036 | 0.442 | 0.067 | 0.062 |
| 4 | 0.031 | 0.326 | 0.057 | 0.053 |
| 5 | 0.044 | 0.326 | 0.078 | 0.037 |

Runtime: 684.0s.


## Train `WS12` → test `W10` (seed 20261025, K=20, t=3)

Coverage: train paths 13516, anomaly instances with paths 2448/2448; benign test with paths 6167/6167.


### Instance level (balanced test set)

| Method | P | R | F1 | FPR | TP/FP/TN/FN |
|---|---|---|---|---|---|
| provdetector | 0.509 | 1.000 | 0.675 | 0.963 | 136/131/5/0 |
| rule_heuristic | 0.000 | 0.000 | 0.000 | 0.000 | 0/0/136/136 |
| whitelist | 0.500 | 1.000 | 0.667 | 1.000 | 136/136/0/0 |
| anomaly_score | 0.500 | 1.000 | 0.667 | 1.000 | 136/136/0/0 |
| frequency_score | 0.500 | 1.000 | 0.667 | 1.000 | 136/136/0/0 |

### Instance level (full test set)

| Method | P | R | F1 | FPR | TP/FP/TN/FN |
|---|---|---|---|---|---|
| provdetector | 0.016 | 1.000 | 0.032 | 0.963 | 136/8168/311/0 |
| rule_heuristic | 0.000 | 0.000 | 0.000 | 0.000 | 0/0/8479/136 |
| whitelist | 0.016 | 1.000 | 0.031 | 1.000 | 136/8479/0/0 |
| anomaly_score | 0.016 | 1.000 | 0.031 | 1.000 | 136/8479/0/0 |
| frequency_score | 0.016 | 1.000 | 0.031 | 1.000 | 136/8479/0/0 |

Path level (LOF threshold 0.5000): P=0.017 R=0.993 F1=0.033 (TP/FP/FN 2280/132995/16).

Path level (balanced): P=0.508 R=0.993 F1=0.672 FPR=0.962; path AUROC=0.427, AUPRC=0.013.


### Ranking (full test set)

| Method | AUROC | AUPRC |
|---|---|---|
| provdetector | 0.572 | 0.020 |
| whitelist | 0.500 | 0.016 |
| anomaly_score | 0.739 | 0.188 |
| frequency_score | 0.488 | 0.015 |

LOF calibration: quantile 0.1, benign-val instance FPR 0.028; whitelist support 0.03 fraction threshold 0.076.


### t sweep (ProvDetector, full test)

| t | P | R | F1 | FPR |
|---|---|---|---|---|
| 1 | 0.016 | 1.000 | 0.031 | 1.000 |
| 2 | 0.016 | 1.000 | 0.031 | 0.992 |
| 3 | 0.016 | 1.000 | 0.032 | 0.963 |
| 4 | 0.016 | 1.000 | 0.032 | 0.962 |
| 5 | 0.016 | 1.000 | 0.032 | 0.959 |

Runtime: 445.9s.

