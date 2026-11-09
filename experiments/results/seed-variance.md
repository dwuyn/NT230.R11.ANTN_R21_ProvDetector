# Seed variance — WS12→WS12, K=20, t=3

Năm seed thay đổi split instance (train/val/test) và seed doc2vec/LOF.
Bảng dưới sinh bằng `make variance` (script `experiments/seed_variance.py`).

| Seed | Prov F1 | Prov FPR | Prov full F1 | Prov AUROC | Freq F1 | Freq FPR | Freq AUROC |
|---|---|---|---|---|---|---|---|
| 1 | 0.945 | 0.116 | 0.133 | 0.943 | 0.905 | 0.209 | 0.950 |
| 2 | 0.935 | 0.140 | 0.140 | 0.955 | 0.935 | 0.140 | 0.951 |
| 3 | 0.945 | 0.116 | 0.145 | 0.950 | 0.887 | 0.256 | 0.952 |
| 4 | 0.915 | 0.186 | 0.114 | 0.948 | 0.915 | 0.186 | 0.951 |
| 20261025 | 0.915 | 0.186 | 0.118 | 0.942 | 0.935 | 0.140 | 0.950 |

| Metric | Mean | Std (sample) | 95% CI half-width | 95% CI |
|---|---|---|---|---|
| Prov F1 | 0.931 | 0.015 | 0.019 | [0.912, 0.950] |
| Prov FPR | 0.149 | 0.035 | 0.044 | [0.105, 0.193] |
| Prov full F1 | 0.130 | 0.014 | 0.017 | [0.113, 0.147] |
| Prov AUROC | 0.948 | 0.005 | 0.007 | [0.941, 0.954] |
| Freq F1 | 0.915 | 0.021 | 0.025 | [0.890, 0.941] |
| Freq FPR | 0.186 | 0.049 | 0.061 | [0.125, 0.247] |
| Freq AUROC | 0.951 | 0.001 | 0.001 | [0.949, 0.952] |

- Các seed: 1, 2, 3, 4, 20261025. Std là độ lệch chuẩn mẫu (ddof=1); 95% CI là
  t-interval `mean ± t(0.975, n−1)·s/√n` với `t(0.975, 4)=2.776`, không phải
  normal approximation.
- ProvDetector F1 0.912–0.950; frequency-only 0.890–0.941. Hai CI **chồng lấn**
  (0.912–0.941), nên không thể kết luận phương pháp nào hơn in-dataset.
- Frequency-only có AUROC trung bình nhỉnh hơn (0.951 vs 0.948) nhưng khoảng
  cách rất nhỏ; không đủ để tuyên bố ưu thế deployment.
- Full-test F1 của ProvDetector 0.130 ± 0.014 phản ánh class imbalance thật
  (43 positive / 3.930 instance), không phải chất lượng ranking.
