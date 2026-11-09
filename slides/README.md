# Slides

Bộ slide báo cáo R21 gồm 15 slide, viết bằng Markdown + Marp.

## Render

Dùng Marp CLI (không cần cài vào venv):

```bash
npx @marp-team/marp-cli slides/slides.md --pdf
npx @marp-team/marp-cli slides/slides.md --html
```

Hoặc mở `slides/slides.md` bằng VS Code + extension **Marp for VS Code** để
preview trực tiếp.

## Nội dung

1. Title
2. Bài toán & phạm vi
3. RQ & threat model
4. Dataset
5. Pipeline
6. Regularity & path selection
7. Embedding & detection
8. Protocol & leakage
9. Kết quả chính
10. 5 seed & ablation
11. Robustness & cross-dataset
12. Error analysis
13. Vì sao kết quả âm tính
14. Giới hạn & đạo đức
15. Kết luận

Số liệu lấy từ `experiments/results/main-table.md`,
`seed-variance.md`, `ablation.md`, `robustness.md`, `ubuntu.md` và
`docs/report.md`.
