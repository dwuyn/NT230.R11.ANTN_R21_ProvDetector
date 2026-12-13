# Slides

Bộ slide báo cáo R21 (19 slide, 16:9) viết bằng Markdown + Marp, theme riêng `theme.css`.

- `slides.md` — nguồn slide
- `theme.css` — theme `r21`
- `make_figs.py` — vẽ biểu đồ vào `img/` (đọc số từ `experiments/results/*.json`;
  số seed-variance và noise lấy từ `seed-variance.md`, `robustness.md`)
- `slides.pdf`, `slides.pptx` — bản đã xuất

## Build lại

```bash
.venv/bin/python slides/make_figs.py
cd slides
npx @marp-team/marp-cli slides.md --theme theme.css --html --allow-local-files --pdf --pdf-outlines -o slides.pdf
npx @marp-team/marp-cli slides.md --theme theme.css --html --allow-local-files --pptx -o slides.pptx
```

Cần Chrome/Chromium (đặt `CHROME_PATH` nếu không tự tìm thấy). PPTX do Marp xuất
là ảnh từng slide, không sửa text trực tiếp được; muốn sửa thì sửa `slides.md`
rồi build lại.

## Nội dung

1. Title · 2. Bài toán · 3. Phạm vi + RQ · 4. Threat model ·
5. TTP → provenance + định nghĩa nhãn · 6. Dataset · 7. Chất lượng dữ liệu ·
8. Pipeline · 9. Path hiếm + embedding + protocol · 10. Đối chiếu paper ·
11. Case study (đồ thị attack vs benign) · 12. Kết quả chính · 13. 5 seed + CI ·
14. Ablation · 15. Robustness + cross-dataset · 16. Error analysis ·
17. Vì sao kết quả âm tính · 18. Threats to validity + giới hạn · 19. Kết luận
