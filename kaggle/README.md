# Chạy R21 trên Kaggle GPU

Mục tiêu: đẩy các experiment nặng (ingest, path selection, Doc2Vec, cross-dataset,
temporal W10) lên Kaggle, không dùng hardware local.

> **Lưu ý quan trọng:** pipeline hiện tại là **CPU-bound**. `gensim` Doc2Vec chạy
> `workers=1` để deterministic; LOF/OCSVM/IsolationForest là scikit-learn CPU.
> Chọn Kaggle accelerator **GPU T4 x2** vẫn được, nhưng GPU sẽ **không được dùng**
> bởi code hiện tại. Kaggle vẫn có lợi vì CPU/RAM và môi trường tách khỏi máy local.
> Muốn dùng GPU thật cần thay detector bằng `cuML` và/hoặc Doc2Vec bằng PyTorch;
> đó là thay đổi phương pháp, không nên trộn vào kết quả hiện tại.

## 1. Chuẩn bị data trên Kaggle

Repo không chứa `data/raw` (17 GB). Tạo **private Kaggle Dataset**:

1. `pku-asal-windows`: upload cây thư mục `data/raw/pku` (chỉ W10 + WS12 là đủ;
   bỏ `SimulatedUbuntu` nếu muốn nhẹ hơn). Cấu trúc phải giữ nguyên:
   ```text
   pku/
     SimulatedW10/...
     SimulatedWS12/...
   ```
2. `provninja-sample`: upload `data/raw-provninja/*.csv`.

Nếu upload bằng CLI, đặt `dataset-metadata.json` cạnh thư mục data (xem mẫu
trong `kaggle/dataset-metadata.example.json`) rồi:

```bash
kaggle datasets create -p data/raw/pku --dir-mode zip
kaggle datasets create -p data/raw-provninja --dir-mode zip
```

## 2. Push notebook

Sửa `kaggle/kernel-metadata.json`:

- `id`: `<your-kaggle-username>/r21-provdetector`
- `dataset_sources`: slug dataset thật của bạn.

Rồi:

```bash
kaggle kernels push -p kaggle
kaggle kernels status <your-kaggle-username>/r21-provdetector
```

Hoặc tạo notebook trên web, upload `kaggle/r21_provdetector.ipynb`, attach 2
dataset, bật **GPU T4 x2** và **Internet**.

## 3. Nội dung notebook

Notebook `r21_provdetector.ipynb` làm các bước:

1. Kiểm tra GPU (`nvidia-smi`) và Python.
2. Clone repo qua HTTPS (repo public), tạo venv Python 3.12 bằng `uv`, cài
   `requirements.txt`.
3. Symlink data từ `/kaggle/input/...` vào `data/raw/...`.
4. `make env && make test`.
5. `make ingest` (Windows ETW → `data/clean/*.parquet`).
6. Chạy 4 cấu hình main + temporal W10 + victim-level.
7. Sinh bảng: `main-table.md`, `confusion-matrices.md`, `seed-variance.md`,
   `error-analysis-*.md`, `victim-level-*.md`.
8. Zip `experiments/results/` vào `/kaggle/working/r21-results.zip`.

Thời gian ước tính trên Kaggle CPU 4 vCPU: ingest ~5–10 phút; 4 run main
~25–40 phút; temporal W10 ~10 phút; tổng ~45–60 phút. Kaggle giới hạn 12 giờ.

## 4. Sau khi chạy

- Tải `r21-results.zip` từ **Output** của notebook.
- Copy đè vào `experiments/results/` local để cập nhật bảng/báo cáo.
- Chạy lại `make check` local (leakage) trước khi commit kết quả.

## 5. Nếu muốn GPU thật

Hai hướng, đều cần benchmark lại vì thay đổi implementation:

1. **Detector GPU:** dùng `cuML` LOF / OneClassSVM / IsolationForest thay
   scikit-learn. LOF chỉ chạy trên ~10–60k path nên lợi ích GPU nhỏ.
2. **Embedding GPU:** thay PV-DM Doc2Vec bằng PyTorch `nn.Embedding` + PV-DM
   training loop, hoặc dùng transformer encoder; khi đó GPU mới có tác dụng.
   Phải pin seed/CUDA deterministic và ghi rõ khác paper.

Không trộn kết quả GPU implementation mới với bảng reproduction hiện tại.
