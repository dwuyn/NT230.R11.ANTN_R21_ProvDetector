---
marp: true
theme: default
paginate: true
size: 16:9
---

# Hunting stealthy malware bằng data provenance

**R21 — Tái lập ProvDetector trên trace công bố**

NT230.R11.ANTN — Research Track

Paper neo: Wang et al., *You Are What You Do*, NDSS 2020

---

## Bài toán và phạm vi

- Stealthy malware: memory injection, fileless/script, LOLBin.
- Không thả binary riêng; chạy trong process hợp pháp.
- File AV / signature / whitelist kém hiệu quả.

**Câu hỏi:** hành vi process trên provenance graph có đủ khác benign để phát hiện?

**Phạm vi:**
- Tái lập phương pháp trên PKU-ASAL Simulated-Data.
- **Không** tái lập F1 = 0.974 trên enterprise data của paper (không public).
- Dataset thay thế: Windows 10 + Windows Server 2012 ETW.
- Cross-check: ProvNinja sample; Ubuntu Sysdig chỉ indicative.

> Kết quả âm tính được báo cáo trung thực, không che.

---

## RQ và threat model

- **RQ1:** top-K path hiếm có trúng ground truth?
- **RQ2:** lineage / frequency / noise đóng góp gì?
- **RQ3:** FP/FN nào chiếm ưu thế?
- **RQ4:** cross-dataset và overhead?

Quan sát: process, file, socket. **Không** thấy memory, registry, command-line.

---

## Dataset

| Trace | Edge | Instance | Malicious start |
|---|---:|---:|---:|
| WS12 benign | 7.19M | 5.033 | 0 |
| WS12 anomaly | 1.08M | 3.180 | 43 |
| W10 benign | 6.02M | 6.201 | 0 |
| W10 anomaly | 1.88M | 2.472 | 136 |
| Ubuntu | 10.3M | 78.841 | 19 (heuristic) |

Nhãn Windows: `is_warn` trên `Process/Start` — **attack process**, không phải victim.

---

## Pipeline

```text
ETW JSONL
  -> parse + normalize (process/file/socket)
  -> G(p): process instance, depth 2, cap 40k
  -> regularity R(e) + top-K=20 rare paths
  -> PV-DM Doc2Vec 100-dim
  -> LOF novelty (k=20)
  -> instance: >= t=3 outlier paths
```

Baseline: rule, whitelist, frequency-only, anomaly-score.

---

## Regularity và path selection

- NoDoze/ProvDetector gốc: host frequency + IN/OUT stability.
- Trace single-host → `H(e)` suy biến = 1.
- Adaptation: `R(e) = freq_instances(e) · OUT(src) · IN(dst)`.
- Path time-respecting, max 5 edge; terminal edge chấm chính xác;
  process chain beam 300; giữ top K=20.

Đây là **adaptation được ghi rõ**, không phải công thức gốc.

---

## Embedding và detection

- Path → câu: `P:exe REL F:path ...`
- PV-DM Doc2Vec: 100 dim, window 3, 100 epoch, workers=1.
- Chỉ train trên benign train paths.
- LOF `novelty=True`, `n_neighbors=20`.
- Threshold path hiệu chuẩn trên benign val (grid quantile, FPR ≤ 5%).
- Instance flag nếu ≥ 3 path outlier.

---

## Protocol và leakage

- Split theo **instance**, không theo event/path.
- In-dataset: 70/15/15 benign; anomaly chỉ test.
- Cross-dataset: 85% benign nguồn train/val; đích test-only.
- `make check`: instance disjoint; path signature overlap train/val = 0.

---

## Kết quả chính (seed 20261025, K=20, t=3)

| Train → Test | Prov F1 | Prov AUROC | Freq F1 | Freq AUROC |
|---|---:|---:|---:|---:|
| WS12 → WS12 | 0.915 | 0.942 | 0.935 | 0.950 |
| W10 → W10 | 0.779 | 0.807 | 0.854 | 0.863 |
| W10 → WS12 | 0.603 | 0.728 | 0.564 | 0.209 |
| WS12 → W10 | 0.675 | 0.572 | 0.667 | 0.488 |

Balanced F1. Full test F1 thấp hơn nhiều vì class imbalance (43/3.930; 136/3.374).

---

## 5 seed và ablation (WS12)

**5 seed:** Prov F1 **0.931 ± 0.015** (95% CI 0.912–0.950);
Freq **0.915 ± 0.021** (0.890–0.941) → CI chồng lấn.

| Cấu hình | F1 | AUROC |
|---|---:|---:|
| rare LOF K=5 | 0.956 | 0.953 |
| rare LOF K=20 | 0.915 | 0.942 |
| rare LOF K=50 | 0.925 | 0.905 |
| random LOF K=20 | 0.945 | 0.903 |
| OCSVM / IF / RobustCov | 0.876 / 0.915 / 0.000 | 0.928 / 0.942 / 0.498 |

---

## Robustness và cross-dataset

- Temporal WS12: F1 0.905 / AUROC 0.942 ≈ random 0.915 / 0.942.
- Temporal W10: Prov F1 0.652 / AUROC 0.750 (random 0.779 / 0.807);
  freq F1 0.866 / AUROC 0.865.
- Noise 25/50/75/90%: recall 1.000 → 0.791 → 0.767 → 0.535.
- Cross-dataset yếu: W10→WS12 path AUROC **0.363**;
  WS12→W10 AUROC 0.572, FPR **0.963**.
- Không thể claim deployment.

---

## Error analysis

**FP:** rare-but-benign của process hợp lệ — WS12: `taskhost`, `taskeng`,
`NGenTask`, `wmiprvse`; W10: `svchost`, `RuntimeBroker`, `pgAdmin4`,
`taskhostw`.

**FN:** short trace, mimicry, missing-telemetry (`rundll32`), under-threshold.

Chain recall: WS12 5/5; W10 37/46 = 0.804.

---

## Vì sao kết quả âm tính?

- Nhãn là **attack process**, không phải victim program.
- Graph malicious lớn hơn: `n_paths` AUROC **0.969** — coverage artifact.
- `min_log` AUROC 0.987; frequency-only đã bắt được tín hiệu rarity.
- Random path không giảm F1 vì gần như mọi path từ attack process đều liên quan.
- Paper label victim program (phần lớn graph benign) — khác biệt cốt lõi.
- Post-hoc victim-level: W10 56 victim, Prov recall **0.411**, balanced F1
  0.554–0.759 tùy định nghĩa victim; WS12 chỉ 4 victim nên không ổn định.
- End-to-end depth 2→5 (3 seed): Prov full F1 0.198 → 0.197 (không cải thiện);
  anomaly-score 0.282 → 0.400.

---

## Giới hạn và đạo đức

- Schema thiếu memory/registry/command-line; injection thuần vô hình.
- Single-host, capture ngắn; W10 raw order không monotone nhưng sorted
  `start` cho temporal split hợp lệ (đã verify).
- Ubuntu labels heuristic (19 positive).
- Chỉ ingest trace công bố; **không chạy malware**, không C2.
- License: PKU-ASAL research-only MIT; ProvNinja BSD-3-Clause.

---

## Kết luận

- Pipeline end-to-end, có protocol, leakage check, baseline, ablation,
  cross-dataset, error analysis, overhead.
- Trên trace mô phỏng, frequency-only ngang/nhỉnh hơn ProvDetector;
  không claim F1=0.974.
- Hướng tiếp theo: **victim-level evaluation**, program-level profile,
  registry/memory telemetry.

**Tái lập:** `make setup && make test && make ws12 && make variance`

Chi tiết: `docs/report.md`
