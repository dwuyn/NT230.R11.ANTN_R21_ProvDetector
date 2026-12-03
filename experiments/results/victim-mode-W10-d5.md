# Victim-mode end-to-end — W10, depth 2 vs 5

- Seed: **20261025** (single-seed; multi-seed variance in
  `victim-mode-seed-variance.md`).
- Victim mode: `first-benign` (first non-attack ancestor).
- Graph depth: benign train/val/test and victim/negative graphs rebuilt at the
  same depth.
- Clean negatives exclude both descendants of malicious processes and ancestors
  whose depth-D graph reaches a malicious process.
- LOF threshold calibrated on benign validation; primary `t=3`.

## Depth 5

- Malicious attack processes: 136; unique victims: **56**; clean negatives:
  **1.490**; test instances: **2.472**.
- Threshold quantile 0.02; val instance FPR 3.24%.

| Method | Set | P | R | F1 | FPR | TP/FP/TN/FN |
|---|---|---:|---:|---:|---:|---|
| ProvDetector | full | 0.141 | 0.393 | 0.208 | 0.055 | 22/134/2282/34 |
| ProvDetector | balanced | 0.917 | 0.393 | 0.550 | 0.036 | 22/2/54/34 |
| Anomaly-score | full | 0.232 | 1.000 | 0.377 | 0.077 | 56/185/2231/0 |
| Anomaly-score | balanced | 0.982 | 1.000 | 0.991 | 0.018 | 56/1/55/0 |

Ranking: ProvDetector AUROC 0.686 / AUPRC 0.079; anomaly-score AUROC 0.984 /
AUPRC 0.550.

`t` sweep (ProvDetector):

| t | Full F1 | Full FPR | Balanced F1 | Balanced FPR |
|---:|---:|---:|---:|---:|
| 1 | 0.135 | 0.131 | 0.614 | 0.089 |
| 2 | 0.176 | 0.075 | 0.568 | 0.036 |
| 3 | 0.208 | 0.055 | 0.550 | 0.036 |
| 4 | 0.254 | 0.039 | 0.550 | 0.036 |
| 5 | 0.101 | 0.031 | 0.215 | 0.036 |

## Depth 2

- Unique victims: **56**; clean negatives: **1.787**; test instances: **2.769**.
- Threshold quantile 0.02; val instance FPR 3.57%.

| Method | Set | P | R | F1 | FPR | TP/FP/TN/FN |
|---|---|---:|---:|---:|---:|---|
| ProvDetector | full | 0.123 | 0.411 | 0.189 | 0.060 | 23/164/2549/33 |
| ProvDetector | balanced | 0.958 | 0.411 | 0.575 | 0.018 | 23/1/55/33 |
| Anomaly-score | full | 0.108 | 1.000 | 0.195 | 0.170 | 56/461/2252/0 |
| Anomaly-score | balanced | 0.848 | 1.000 | 0.918 | 0.179 | 56/10/46/0 |

## So sánh depth 2 → 5

| Method | Depth | Balanced F1 | Recall | Full F1 |
|---|---:|---:|---:|---:|
| ProvDetector | 2 | 0.575 | 0.411 | 0.189 |
| ProvDetector | 5 | 0.550 | 0.393 | 0.208 |
| Anomaly-score | 2 | 0.918 | 1.000 | 0.195 |
| Anomaly-score | 5 | 0.991 | 1.000 | 0.377 |

## Diễn giải

- Tăng graph depth 2 → 5 **không cải thiện** ProvDetector (balanced F1 0.575 →
  0.550; recall 0.411 → 0.393). Nút thắt là embedding/LOF, không phải độ sâu
  graph.
- Anomaly-score hưởng lợi rõ: full F1 0.195 → 0.377, balanced 0.918 → 0.991,
  vì victim graph depth 5 chứa chuỗi tấn công sâu và path hiếm nhất trở nên rất
  hiếm. Đây là tín hiệu mạnh cho hướng “victim graph + path rarity”, nhưng cũng
  cảnh báo LOF trên embedding chưa khai thác được tín hiệu đó.
- Kết quả single-seed; cần lặp seed và paper-aligned victim label trước khi claim.

## Caveat

- Victim labels là heuristic (first benign ancestor), không phải ground truth
  victim program của paper.
- Chỉ instance-level; path-level chưa relabel theo victim unit.
- Cùng raw data W10; không phải đánh giá cross-dataset.
