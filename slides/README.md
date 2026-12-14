# Slides

Bộ slide báo cáo R21 viết bằng Markdown + Marp, theme riêng `theme.css`:
20 slide chính (khoảng 15–18 phút) và 2 slide phụ lục (chỉ mở khi được hỏi).
Mỗi slide có **speaker note** (kịch bản nói) trong comment HTML cuối slide.

- `slides.md` — nguồn slide + speaker note
- `theme.css` — theme `r21`
- `make_figs.py` — vẽ biểu đồ và concept map vào `img/` (đọc số từ
  `experiments/results/*.json`; số seed-variance và noise lấy từ
  `seed-variance.md`, `robustness.md`; concept map theo sơ đồ mermaid trong
  `docs/threat-model.md` §2bis)
- `slides.pdf`, `slides.pptx` — bản đã xuất

## Build lại

```bash
.venv/bin/python slides/make_figs.py
cd slides
npx @marp-team/marp-cli slides.md --theme theme.css --html --allow-local-files --pdf --pdf-outlines --pdf-notes -o slides.pdf
npx @marp-team/marp-cli slides.md --theme theme.css --html --allow-local-files --pptx -o slides.pptx
```

Cần Chrome/Chromium (đặt `CHROME_PATH` nếu không tự tìm thấy). PPTX do Marp xuất
là ảnh từng slide, không sửa text trực tiếp được; muốn sửa thì sửa `slides.md`
rồi build lại.

## Xem speaker note

- **PPTX:** mở bằng PowerPoint / LibreOffice Impress, bật *Presenter View*; note
  nằm ở khung Notes của từng slide.
- **PDF:** note được nhúng dạng annotation (`--pdf-notes`), xem trong trình đọc
  PDF có hỗ trợ comment.
- **Marp:** `npx @marp-team/marp-cli slides.md --theme theme.css --html
  --allow-local-files --server`, mở slide rồi bấm `P` để vào presenter view.

## Nội dung

1. Title · 2. Bài toán · 3. Phạm vi + RQ · 4. Threat model · 5. Concept map ·
6. TTP → provenance + định nghĩa nhãn · 7. Dataset · 8. Chất lượng dữ liệu ·
9. Pipeline · 10. Path hiếm + embedding + protocol · 11. Đối chiếu paper ·
12. Case study (đồ thị attack vs benign) · 13. Kết quả chính + confusion matrix ·
14. 5 seed + CI · 15. Ablation · 16. Robustness + cross-dataset ·
17. Error analysis · 18. Vì sao kết quả âm tính (bảng đặc trưng) ·
19. Threats to validity + giới hạn · 20. Kết luận

Phụ lục: A1. Overhead theo giai đoạn · A2. ProvNinja, Ubuntu, venue note
