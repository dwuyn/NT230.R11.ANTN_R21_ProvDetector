# Requirements audit — R21 vs đề bài và rubric

> Nguồn: `docs/source/NT230-FinaL-topics-final-v22.sept2026.xlsm`,
> sheet `Research Track` dòng 25 (R21) và sheet `Research Track - Rubric`.
> Audit ngày 2026-10-25, cập nhật 2026-11-10 sau khi hoàn tất T16.
> Kết luận ngắn: **HM1–HM5 đã có artifact tương ứng**; container và temporal
> W10 đã xong; việc còn lại (người thứ 2 chạy lại) là khuyến nghị, không chặn nộp.

## 1. Yêu cầu đề tài R21

Đề yêu cầu: tái lập data-provenance hunting trên trace công bố/workload mô
phỏng; so sánh stealthy vs benign theo **lineage, tần suất, chuỗi hoạt động,
mức nhiễu**; sản phẩm gồm mã thu thập/chuẩn hóa provenance, schema, kịch bản
lặp lại, baseline, kết quả detection/overhead, case study trace, đánh giá FP từ
ứng dụng bình thường, giới hạn telemetry/privacy/drift/giả định stealth.

| Yêu cầu | Minh chứng | Trạng thái |
|---|---|---|
| Pipeline quan hệ process–file–network | `src/ingest`, `src/graph`, schema 3 entity/5 relation | ✅ |
| Trace công bố / workload mô phỏng | PKU-ASAL WS12 + W10; ProvNinja cross-check | ✅ |
| So sánh lineage | `src/graph` family + case study chain `cmd→agent→powershell` | ✅ |
| So sánh tần suất | `FrequencyDB`, `frequency_score`, whitelist | ✅ |
| So sánh chuỗi hoạt động | top-K causal path + doc2vec | ✅ |
| Mức nhiễu | `experiments/results/signal-noise.md` + `robustness.md` (noise 25–90%) | ✅ |
| Mã **thu thập** provenance | Chỉ có parser/chuẩn hóa trace công bố; **không có collector Sysmon/ETW** | ⚠️ ingest-first, đã ghi rõ |
| Schema | `src/ingest/schema.py`, `docs/data-card.md` | ✅ |
| Kịch bản lặp lại | `experiments/protocol.md`, `Makefile`, `scripts/ingest_all.sh`, seed | ✅ |
| Baseline | rule, whitelist, frequency, anomaly-score, 3 detector phụ | ✅ |
| Kết quả detection | `main-table.md`, `confusion-matrices.md` | ✅ |
| Overhead | `experiments/results/overhead.md` (runtime, storage, per-stage) | ✅ runtime + storage + per-stage timings |
| Case study trace | `docs/case-studies.md` + 4 hình graph | ✅ |
| FP từ ứng dụng bình thường | `docs/error-analysis.md` (NGenTask, svchost, pgAdmin, Chrome) | ✅ |
| Giới hạn telemetry | `docs/threat-model.md` §2, `docs/limitations.md` §5 | ✅ |
| Privacy | `docs/data-card.md` §8, `docs/limitations.md` | ✅ mức mô tả |
| Workload drift | `docs/limitations.md` §6, cross-dataset kết quả | ✅ |
| Giả định stealth | `docs/threat-model.md` §4 | ✅ |
| Venue | Đề ghi NDSS 2025; paper thực tế NDSS 2020 — đã verify và ghi `docs/venue-note.md` | ⚠️ cần GV xác nhận |

## 2. Rubric 5 hạng mục

### HM1 — Hiểu đối tượng mã độc và câu hỏi NC (2.0)

- Có: threat model, concept map, bảng TTP→provenance, label book, 4 RQ,
  benign/malicious/rare-but-benign/missing-telemetry.
- Thiếu so với mức khá/giỏi: **family/variant** và **điều kiện kích hoạt**
  không có trong dataset (nhãn chỉ là `is_warn` trên process start); không thể
  phân tích family như paper.
- Kết luận: **Đạt**; chưa đủ "khá/giỏi" ở mục family/trigger.

### HM2 — Tái lập phương pháp (3.0)

- Có: pipeline đầy đủ, config, seed, env lock, protocol, leakage check, 4 cấu
  hình, baseline, ablation random/detector/K, bảng so sánh paper (ghi rõ khác
  dataset).
- Đã có K=5/20/50, noise 25–90%, temporal; thiếu notebook (thay bằng script +
  JSON log).
- Đã có 5-seed variance (`experiments/results/seed-variance.md`): ProvDetector
  F1 0.931±0.015 (95% CI [0.912, 0.950]), frequency 0.915±0.021
  (95% CI [0.890, 0.941]); hai CI chồng lấn.
- Kết luận: **Đạt**; "khá/giỏi" đã đủ về ablation/seed.

### HM3 — Dataset và chất lượng dữ liệu (2.0)

- Có: manifest + SHA-256, data card, schema, label guide, duplicate audit,
  leakage control, cross-dataset split, license/ethics.
- Đã có temporal WS12 và W10 (W10: Prov F1 0.652 / AUROC 0.750; frequency
  F1 0.866 / AUROC 0.865; split ordered).
- Đã có metric Ubuntu heuristic (`experiments/results/ubuntu.md`): Prov F1
  0.174, frequency 0.625, anomaly-score 0.686; 19 positive.
- Không có ground-truth victim program trong PKU-ASAL; audit
  `docs/victim-label-audit.md`. Victim-level chỉ là proxy, không so sánh trực
  tiếp với paper.
- Không còn gap temporal: W10 split đã verify ordered và chạy metric.
- Kết luận: **Đạt**; gap còn lại là victim ground truth (không có trong dataset,
  đã audit).

### HM4 — Thực nghiệm, phân tích, phản biện (2.5)

- Có: P/R/F1/FPR, confusion matrix, error taxonomy, FP/FN cụ thể, limitations,
  threats-to-validity, cross-dataset, case study, signal/noise analysis.
- Đã có seed variance + 95% CI, temporal, noise, cross-dataset, case study.
- Đã có post-hoc victim-level (`experiments/victim_eval.py`,
  `experiments/results/victim-level-*.md`): W10 56 victim (first-benign),
  Prov recall 0.411, balanced F1 0.554; dao động 0.554–0.759 tùy định nghĩa
  victim. WS12 chỉ 4 victim nên không ổn định.
- Kết luận: **Đạt**; đã có CI và báo cáo tổng hợp (`docs/report.md`).

### HM5 — Tái lập, đạo đức, trình bày (0.5)

- Có: README, env lock, checksum, VM notes, test, hình, repo public, không
  malware; `docs/report.md`, `slides/slides.md`, `Dockerfile`; clean-room
  verification pass (`docs/independent-verification.md`, balanced F1 0.915).
- Còn khuyến nghị: một người thứ hai chạy lại và ký xác nhận độc lập.
- Kết luận: **Đạt**; mục còn lại là khuyến nghị, không chặn nộp.

## 3. Các tuyên bố cần tránh

- **Không** nói "tái lập F1=0.974" hoặc "tái lập kết quả paper": dataset khác,
  nhãn khác, kết quả khác.
- **Không** nói frequency-only thua ProvDetector: qua 5 seed nó ngang
  (0.915 ± 0.021 vs 0.931 ± 0.015; CI chồng lấn); embedding chỉ
  chuyển tốt hơn ở W10→WS12.
- **Không** nói random paths kém: ablation cho thấy không giảm F1, vì nhãn là
  attack process.
- **Không** nói cross-dataset hoạt động: WS12→W10 FPR 96%.

## 4. Việc còn lại

1. [x] `docs/report.md` theo đúng 5 hạng mục + bảng cross-ref artifact.
2. [x] `slides/slides.md` 20 slide chính + 2 phụ lục, có speaker note (PDF/PPTX đã xuất) + hướng dẫn build.
3. [x] Container (`Dockerfile`, `.dockerignore`) — build + 18 test pass.
4. [x] Temporal W10 đã chạy local: split ordered; ProvDetector F1 0.652 /
   AUROC 0.750, frequency-only F1 0.866 / AUROC 0.865.
5. [x] Clean-room verification (`scripts/independent_verify.sh`) pass:
   balanced F1 0.915; người thứ hai chạy lại vẫn là khuyến nghị.

## 5. Kết luận

Đồ án đã có **pipeline thật, dữ liệu thật, kết quả thật, phân tích lỗi thật**.
HM1–HM5 đều có artifact tương ứng; report và slide đã hoàn tất, CI 5 seed đã
có; container và temporal W10 đã xong. Việc còn lại duy nhất (người thứ 2 chạy
lại độc lập) là khuyến nghị. Không có artifact nguy hiểm hoặc dữ liệu cá nhân
trong repo.
