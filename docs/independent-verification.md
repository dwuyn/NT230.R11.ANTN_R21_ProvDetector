# Independent clean-room verification

- **Ngày:** 2026-12-03
- **Commit được verify:** `218c79c` (snapshot `git archive HEAD` tại thời điểm chạy)
- **Công cụ:** `bash scripts/independent_verify.sh`
- **Môi trường:** Docker image build từ snapshot HEAD; Python 3.12.12; raw data
  mount read-only; `data/clean` và `experiments/results` là thư mục tạm, không
  dùng venv/cache local.

## Quy trình

1. `git archive HEAD` → thư mục tạm (không lấy working tree, `.venv`, cache).
2. `docker build` từ snapshot.
3. Mount `data/raw` read-only, mount `data/clean` và `experiments/results` rỗng.
4. Chạy trong container:

```bash
make env && make test && make ingest && make ws12
```

## Kết quả

| Bước | Kết quả |
|---|---|
| `make env` | `ENV OK` (Python 3.12.12, numpy 1.26.4, pandas 2.2.3, sklearn 1.5.2, gensim 4.4.0) |
| `make test` | 16 passed (snapshot trước khi thêm `test_labels.py`) |
| `make ingest` | WS12: 7.191.156 edge / 5.033 instance; W10: 6.015.438 / 6.201; anomaly 43 / 136 malicious start |
| `make ws12` | balanced F1 **0.915** (expected 0.915) |
| So sánh | **PASS** |

Chi tiết instance-level:

- ProvDetector balanced: TP 43 / FP 8 / TN 35 / FN 0, F1 0.9149.
- Full test: TP 43 / FP 642 / TN 3245 / FN 0, F1 0.1181.
- Path-level: TP 606 / FP 7569 / FN 9. Local run cùng commit có FP 7449;
  **path-level không bit-identical** dù instance-level khớp.

## Kết luận

- **Instance-level reproduction: PASS.** Kết quả balanced F1 0.915 tái lập
  trong môi trường sạch, không cache, không venv local.
- **Path-level counts có thể lệch nhỏ** giữa Python 3.12.12 (Docker) và
  3.12.13 (local) hoặc do numerical differences trong gensim/LOF. Không nên
  claim path-level bit-identical.
- Đây là clean-room tự động, **không thay thế hoàn toàn** một người thứ hai
  độc lập; vẫn nên nhờ teammate chạy `make setup && make env && make test &&
  make ws12` và ký xác nhận.

## Cách chạy lại

```bash
bash scripts/independent_verify.sh
```

Script fail nếu balanced F1 khác 0.915; kết quả tạm ở
`/tmp/r21-independent-verify/results`.
