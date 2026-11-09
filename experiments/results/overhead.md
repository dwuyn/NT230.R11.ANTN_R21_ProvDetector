# Overhead measurements

Measured on the lab machine (16 vCPU, 14 GB RAM, Linux 6.18, Python 3.12.13,
gensim 4.4.0, sklearn 1.5.2). Times are wall-clock; per-stage breakdown is
reported below.

| Stage | Measurement |
|---|---|
| Ingest all four Windows traces (WS12 + W10 benign/anomaly) | 218 s total (parser log, 17.1M events) |
| Ubuntu Sysdig parse (10.5 GB JSON) | ~4 min (`make ubuntu`) |
| Storage, raw archives + extracted JSON | 17 GB (`data/raw`: Windows 6.5 GB + Ubuntu 11 GB) |
| Storage, normalised Parquet | 143 MB (`data/clean`, 6 event/node/instance sets incl. Ubuntu) |
| Path caches (K=20, rare) | 165 MB (`experiments/results/cache`) |
| Figures | 2.5 MB |

| Train → Test | Runtime (s) | Train paths | Test benign paths | Anomaly paths |
|---|---|---|---|---|
| WS12 → WS12 | 150.8 | 13,516 | 2,806 | 17,132 |
| W10 → W10 | 507.9 | 58,434 | 12,668 | 34,456 |
| W10 → WS12 | 684.0 | 58,434 | 99,185 | 58,731 |
| WS12 → W10 | 445.9 | 13,516 | 99,951 | 40,165 |

### Per-stage timing (seed 20261025, cold cache)

Code ghi `timings_seconds` vào JSON. Đo lại với code hiện tại:

| Stage | WS12→WS12 (s) | W10→W10 (s) |
|---|---:|---:|
| Load traces | 7.5 | 9.0 |
| Frequency DB build | 5.3 | 3.5 |
| Path selection (train/val/benign/anomaly) | 4.0 | 27.9 |
| Doc2Vec training | 37.1 | 145.1 |
| Detector fit + train inference | 35.7 | 149.9 |
| Validation/test/anomaly inference + calibration | 59.6 | 167.9 |
| Baselines + metrics | 1.7 | 4.5 |
| **Total wall time** | **150.8** | **507.9** |

Path selection rẻ vì terminal file/socket edges được chấm trực tiếp; chi phí
chính nằm ở Doc2Vec inference (100 epoch/path) và LOF scoring. W10 có nhiều
path hơn (58k train, 46k test) nên mọi stage nặng hơn. Con số này thay thế ghi
chú "per-stage timers are a known gap" trước đây.

Runtime covers path selection, doc2vec training, inference (100 epochs/path) and
LOF. Ingest is excluded because it runs once per dataset. The W10→WS12 and
WS12→W10 configurations are slower because the target benign trace has 5–6k
instances and ~100k paths.

Reference points from the paper (different hardware and dataset, not directly
comparable): graph build ~5 s + path selection ~2 s per instance; doc2vec
training 94 s for 30k paths; LOF 39 s.
