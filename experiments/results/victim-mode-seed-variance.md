# Victim-mode seed variance

Dataset **W10**, victim mode `first-benign`, graph depths 2, 5.

| Depth | Method | Set | n | Mean F1 | Std | 95% CI | Mean recall |
|---:|---|---|---:|---:|---:|---|---:|
| 2 | provdetector | full | 3 | 0.198 | 0.010 | [0.173, 0.223] | 0.500 |
| 2 | provdetector | balanced | 3 | 0.638 | 0.149 | [0.269, 1.008] | 0.500 |
| 2 | anomaly_score | full | 3 | 0.282 | 0.160 | [-0.115, 0.679] | 1.000 |
| 2 | anomaly_score | balanced | 3 | 0.927 | 0.051 | [0.801, 1.054] | 1.000 |
| 5 | provdetector | full | 3 | 0.197 | 0.026 | [0.133, 0.261] | 0.369 |
| 5 | provdetector | balanced | 3 | 0.522 | 0.032 | [0.441, 0.603] | 0.369 |
| 5 | anomaly_score | full | 3 | 0.400 | 0.074 | [0.215, 0.584] | 1.000 |
| 5 | anomaly_score | balanced | 3 | 0.980 | 0.027 | [0.913, 1.048] | 1.000 |

95% CI is the t-interval `mean ± t(0.975, n−1)·s/√n`; seeds are the `--seed` values in the result filenames.

## Diễn giải

- 3 seed: 20261025, 1, 2; `t(0.975, 2)=4.303`.
- ProvDetector: depth 2 full F1 0.198 ± 0.010; depth 5 full F1 0.197 ± 0.026.
  Balanced F1 0.638 → 0.522 nhưng CI depth 2 rất rộng (0.269–1.008) do chỉ 56
  positive; **không có bằng chứng depth 5 cải thiện ProvDetector**.
- Anomaly-score: depth 2 full F1 0.282 ± 0.160 / balanced 0.927 ± 0.051;
  depth 5 full F1 0.400 ± 0.074 / balanced 0.980 ± 0.027. Depth 5 giúp
  path-rarity baseline rõ ràng hơn.
- CI có cận trên >1.0 do n nhỏ; nên đọc full F1 (2.472–2.769 instance) là chính.
