# NT230.R11.ANTN_R21_ProvDetector

Đồ án Research Track NT230 — đề tài **R21: Hunting stealthy malware bằng data provenance**.
Paper neo: *You Are What You Do: Hunting Stealthy Malware via Data Provenance Analysis*,
NDSS 2020 (DOI 10.14722/ndss.2020.24167).

> Đây là **tái lập phương pháp** trên trace công bố (PKU-ASAL Simulated-Data),
> **không** phải tái lập con số F1=0.974 trên dataset enterprise riêng của paper
> (dataset gốc không public).

## Trạng thái

- [x] T00 môi trường Python 3.12 + pin dependency (`requirements.txt`, `environment.lock`)
- [x] T03 tải + checksum PKU-ASAL W10/WS12, ProvNinja sample; data card
- [x] T04 parser ETW + ProvNinja paragraph → schema provenance, có test
- [x] T05 graph theo process instance + hình mẫu
- [x] T06 regularity score + top-K path hiếm
- [x] T07 baseline rule / whitelist / anomaly-score
- [x] T08 doc2vec PV-DM + LOF + cross-check ProvNinja
- [x] T09 protocol + leakage check
- [x] T10 chạy in-dataset WS12/W10 + cross-dataset + 5-seed variance + temporal/noise/K ablation
- [x] T11 ablation: random paths, detector LOF/OCSVM/IF/RobustCov, K=5/20/50, noise 25–90%, temporal
- [x] T12 error analysis sơ bộ
- [x] T13 overhead (runtime từng run)
- [x] T14 case study (`docs/case-studies.md`, 4 case)
- [x] T15 README/env/checksum/vm-notes
- [x] T16 báo cáo + slide (`docs/report.md`, `slides/slides.md`)

## Quick start

```bash
make setup          # uv venv 3.12 + pip install -r requirements.txt
make env            # in phiên bản, kiểm tra pin
make test           # 18 unit test
make ingest         # parse 4 Windows JSONL -> data/clean/*.parquet
make ubuntu         # parse Ubuntu Sysdig (10.5 GB, ~4 phút)
make ws12           # experiment WS12 -> WS12
make w10            # experiment W10  -> W10
make temporal-w10   # W10 temporal split
make cross          # W10 -> WS12 và WS12 -> W10
make check          # leakage check trên cache
make variance       # 5-seed mean/std/95% CI
```

Hoặc chạy một cấu hình:

```bash
.venv/bin/python -m src.experiment --train WS12 --test WS12 --seed 20261025
```

Kết quả: `experiments/results/*.json`, `*_predictions.csv`;
bảng tổng hợp: `.venv/bin/python experiments/format_results.py` với 4 JSON
main (xem `docs/report.md` Phụ lục A).
Hình: `experiments/figs/`.

## Pipeline

```mermaid
flowchart LR
    A[ETW JSONL] --> B[src/ingest<br/>lifecycle + normalize]
    B --> C[src/graph<br/>G(p): process/file/socket]
    C --> D[src/select<br/>regularity score + top-K paths]
    D --> E[src/embed<br/>doc2vec PV-DM 100d]
    E --> F[src/detect<br/>LOF + threshold t]
    C --> G[src/baseline<br/>rule / whitelist / score]
    F --> H[experiments/results]
    G --> H
```

- **Instance** = một `Process/Start`…`Process/Stop`, ghép bằng `UniqueProcessKey`;
  graph mở rộng tới con/cháu depth 2 để bắt chain `victim → shell → payload`.
- **Regularity** `R(e)=freq_instances(e)·OUT(src)·IN(dst)` (thích nghi cho
  single-host; ghi rõ trong `experiments/protocol.md`).
- **Split** theo instance: 70/15/15 benign, anomaly chỉ test.
- **Threshold** LOF calibrate trên benign validation để FPR instance ≤ 5%;
  t=3 (quét 1…5).

## Kết quả chính (seed 20261025, K=20, t=3)

| Train → Test | ProvDetector F1 (balanced) | AUROC | Frequency-only F1 | Frequency AUROC |
|---|---|---|---|---|
| WS12 → WS12 | 0.915 | 0.942 | 0.935 | 0.950 |
| W10 → W10 | 0.779 | 0.807 | 0.854 | 0.863 |
| W10 → WS12 | 0.603 | 0.728 | 0.564 | 0.209 |
| WS12 → W10 | 0.675 (FPR 0.96) | 0.572 | 0.667 (FPR 1.0) | 0.488 |

Đọc đúng: qua 5 seed, ProvDetector F1 = **0.931 ± 0.015** (95% CI
[0.912, 0.950]), frequency-only **0.915 ± 0.021** (95% CI [0.890, 0.941]).
Hai CI chồng lấn (0.912–0.941), nên **không thể kết luận phương pháp nào hơn**
in-dataset. Embedding chỉ chuyển tốt hơn ở chiều W10→WS12. Random-path ablation
cũng không giảm F1 vì nhãn là chính attack process (xem `ablation.md`,
`seed-variance.md`). Đây là kết quả âm tính trung thực, không phải tái lập
F1=0.974.

- Bảng đầy đủ: `experiments/results/main-table.md`, `ablation.md`,
  `robustness.md` (temporal/noise/K), `ubuntu.md` (heuristic-label Linux).
- Cross-check ProvNinja: `experiments/results/provninja-check.json`.
- Error analysis: `docs/error-analysis.md`.
- Victim-level post-hoc (`experiments/victim_eval.py`): W10 56 victim
  (first-benign), ProvDetector full F1 0.189 / recall 0.411; balanced F1
  0.554. Định nghĩa victim làm F1 balanced dao động 0.554–0.759
  (first-benign / immediate-parent / chain-root). WS12 chỉ có 4 victim nên
  không ổn định.
- End-to-end victim-mode depth 2 vs 5 (3 seed): ProvDetector full F1
  0.198 ± 0.010 → 0.197 ± 0.026 (không cải thiện); anomaly-score 0.282 → 0.400.
  Chi tiết: `experiments/results/victim-mode-seed-variance.md`.

## Docker

Image chỉ chứa code + dependency, không chứa `data/` (17 GB). Mount dữ liệu khi
chạy experiment:

```bash
docker build -t r21-provdetector .
docker run --rm r21-provdetector                  # 18 unit tests
docker run --rm -v "$PWD/data:/app/data" r21-provdetector \
  python -m src.experiment --train WS12 --test WS12
```

## Kaggle GPU (optional)

Local là mặc định cho đồ án này. Notebook Kaggle chỉ dùng khi cần offload;
`kaggle/r21_provdetector.ipynb`:

1. Upload private dataset `pku-asal-windows` (cây `pku/SimulatedW10` +
   `pku/SimulatedWS12`) và `provninja-sample`.
2. Sửa `kaggle/kernel-metadata.json` (username + dataset slug).
3. `kaggle kernels push -p kaggle` hoặc upload notebook trên web; bật
   **GPU T4 x2** + **Internet**.
4. Notebook tự clone repo, tạo venv Python 3.12, ingest, chạy main + temporal
   + 5 seed + victim-level, và zip `experiments/results/`.

Lưu ý: pipeline hiện tại **CPU-bound**; GPU không được dùng bởi code hiện tại.
Chi tiết và hướng GPU thật: `kaggle/README.md`.

## Dữ liệu

| Trace | Benign | Anomaly | Malicious starts |
|---|---|---|---|
| WS12 | 5,033 inst / 7.19M edges | 3,180 / 1.08M | 43 |
| W10 | 6,201 / 6.02M | 2,472 / 1.88M | 136 |
| Ubuntu (Sysdig, heuristic labels) | 69,300 / 9.0M | 9,541 / 1.28M | 19 |

Xem `docs/data-card.md`, checksum `data/manifest.csv`.
Ubuntu đã parse với nhãn heuristic từ annotation gốc; chưa dùng cho metric chính.

## Tài liệu

- `docs/R21-research-synthesis.md` — phân tích paper, dữ liệu, rubric.
- `docs/R21-work-plan.md` — kế hoạch T00–T16.
- `docs/threat-model.md`, `docs/label-book.md` — hạng mục 1.
- `docs/victim-label-audit.md` — audit vì sao PKU-ASAL không có ground-truth
  victim program; victim-level chỉ là proxy.
- `docs/data-card.md`, `docs/checksums.md` — hạng mục 3.
- `experiments/protocol.md` — protocol khóa.
- `docs/limitations.md`, `docs/error-analysis.md`, `experiments/results/error-analysis-*.md` — hạng mục 4.
- `experiments/results/main-table.md`, `ablation.md`, `robustness.md`, `confusion-matrices.md`, `seed-variance.md`, `signal-noise.md`, `path-sanity.md` — bảng kết quả.
- `docs/report.md` — báo cáo tổng hợp 5 hạng mục rubric.
- `slides/slides.md` — 20 slide chính + 2 phụ lục (Marp) có speaker note, bản xuất `slides.pdf`/`slides.pptx`, hướng dẫn build trong `slides/README.md`.
- `docs/requirements-audit.md` — đối chiếu đề bài/rubric và danh sách gap.
- `docs/venue-note.md` — NDSS 2020 vs đề "NDSS 2025".

## An toàn

Chỉ ingest trace công bố; **không tải/chạy mẫu malware**, không C2, không payload.
ProvNinja (BSD-3-Clause) và PKU-ASAL (research-only MIT) dùng cho mục đích học thuật.
