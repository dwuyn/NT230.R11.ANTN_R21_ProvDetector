"""Render the charts and the concept map used in slides.md into slides/img/.

Main-table numbers are read from experiments/results/*.json; seed-variance and
noise numbers are copied from seed-variance.md and robustness.md. The concept
map mirrors the mermaid diagram in docs/threat-model.md §2bis, drawn as SVG
because mermaid-cli does not run reliably under the local Chromium.
"""
from __future__ import annotations

import html
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parent.parent
RES = ROOT / "experiments" / "results"
OUT = Path(__file__).resolve().parent / "img"
OUT.mkdir(exist_ok=True)

NAVY, ORANGE, GREY, RED = "#1f3a5f", "#e8833a", "#8a94a3", "#c0392b"
plt.rcParams.update({"font.size": 15, "axes.spines.top": False, "axes.spines.right": False})

MAIN = [
    ("WS12→WS12", "WS12_WS12_k20_L5_rare_lof_random_noise0_seed20261025.json"),
    ("W10→W10", "W10_W10_k20_L5_rare_lof_random_noise0_seed20261025.json"),
    ("W10→WS12", "W10_WS12_k20_L5_rare_lof_random_noise0_seed20261025.json"),
    ("WS12→W10", "WS12_W10_k20_L5_rare_lof_random_noise0_seed20261025.json"),
]


def main_chart() -> None:
    labels, prov, freq = [], [], []
    for name, fn in MAIN:
        m = json.loads((RES / fn).read_text())["methods"]
        labels.append(name)
        prov.append(m["provdetector"]["balanced"]["f1"])
        freq.append(m["frequency_score"]["balanced"]["f1"])
    fig, ax = plt.subplots(figsize=(10, 4.6))
    x = range(len(labels))
    w = 0.36
    b1 = ax.bar([i - w / 2 for i in x], prov, w, label="ProvDetector (doc2vec + LOF)", color=NAVY)
    b2 = ax.bar([i + w / 2 for i in x], freq, w, label="Frequency-only", color=ORANGE)
    for bars in (b1, b2):
        ax.bar_label(bars, fmt="%.2f", padding=3, fontsize=13)
    ax.set_xticks(list(x), labels)
    ax.set_ylim(0, 1.1)
    ax.set_ylabel("Balanced F1")
    ax.legend(frameon=False, loc="upper right")
    fig.tight_layout()
    fig.savefig(OUT / "main.png", dpi=160, transparent=True)
    plt.close(fig)


def seed_chart() -> None:
    rows = [("ProvDetector", 0.931, 0.912, 0.950, NAVY), ("Frequency-only", 0.915, 0.890, 0.941, ORANGE)]
    fig, ax = plt.subplots(figsize=(10, 3.4))
    for i, (name, mean, lo, hi, col) in enumerate(rows):
        ax.errorbar(mean, i, xerr=[[mean - lo], [hi - mean]], fmt="o", color=col, capsize=8, ms=11, lw=3)
        ax.text(hi + 0.004, i, f"{mean:.3f} [{lo:.3f}, {hi:.3f}]", va="center", fontsize=14)
    ax.axvspan(0.912, 0.941, color=GREY, alpha=0.18)
    ax.text(0.9265, 1.55, "CI chồng lấn", ha="center", color=GREY, fontsize=13)
    ax.set_yticks([0, 1], [r[0] for r in rows])
    ax.set_ylim(-0.6, 1.9)
    ax.set_xlim(0.87, 1.0)
    ax.set_xlabel("Balanced F1, 5 seed, 95% CI (t-interval)")
    fig.tight_layout()
    fig.savefig(OUT / "seed.png", dpi=160, transparent=True)
    plt.close(fig)


def noise_chart() -> None:
    noise = [0, 25, 50, 75, 90]
    recall = [1.000, 1.000, 0.791, 0.767, 0.535]
    f1 = [0.915, 0.915, 0.800, 0.786, 0.622]
    fig, ax = plt.subplots(figsize=(7, 4.6))
    ax.plot(noise, recall, "o-", color=RED, lw=3, ms=9, label="Recall")
    ax.plot(noise, f1, "s-", color=NAVY, lw=3, ms=9, label="F1")
    for n, r in zip(noise, recall, strict=True):
        ax.text(n, r + 0.04, f"{r:.2f}", ha="center", fontsize=12, color=RED)
    ax.set_xlabel("% malicious path bị thay bằng path benign")
    ax.set_xticks(noise)
    ax.set_ylim(0.4, 1.15)
    ax.legend(frameon=False, loc="lower left")
    fig.tight_layout()
    fig.savefig(OUT / "noise.png", dpi=160, transparent=True)
    plt.close(fig)

# Concept map: same nodes and edges as docs/threat-model.md §2bis.
STYLE = {
    "threat": ("#fdf1ef", "#c0392b", "#1c2530"),
    "core": ("#1f3a5f", "#1f3a5f", "#ffffff"),
    "plain": ("#eef2f7", "#1f3a5f", "#1c2530"),
    "gap": ("#fff6ee", "#e8833a", "#1c2530"),
}
# id: (x, y, w, h, style, lines); first line is bold
NODES = {
    "SM": (20, 262, 240, 116, "threat", ["Stealthy malware", "giả mạo / lạm dụng", "process tin cậy"]),
    "T1": (400, 20, 260, 64, "threat", ["Memory injection", "hollowing / DLL / thread"]),
    "T2": (400, 100, 260, 64, "threat", ["Office macro, DDE,", "PowerShell"]),
    "T3": (400, 180, 260, 64, "threat", ["LOLBin: certutil,", "rundll32, mshta, wmic"]),
    "AV": (400, 260, 260, 64, "threat", ["File AV / whitelist", "không thấy payload"]),
    "OS": (400, 400, 260, 64, "plain", ["OS kernel / ETW"]),
    "PG": (720, 400, 240, 64, "core", ["Provenance graph", "process – file – socket"]),
    "P": (1030, 400, 240, 64, "plain", ["Process bị chiếm", "graph phần lớn benign"]),
    "CP": (1350, 400, 240, 64, "plain", ["Causal path hiếm", "(marginal deviation)"]),
    "DET": (1350, 226, 240, 84, "core", ["ProvDetector", "regularity + doc2vec", "+ LOF"]),
    "AL": (1350, 70, 240, 64, "core", ["Cảnh báo", "process bị chiếm"]),
    "MISS": (720, 540, 260, 84, "gap", ["Điểm mù telemetry", "memory, registry, DNS;", "command-line không dùng"]),
    "LIM": (1040, 540, 300, 84, "gap", ["Giới hạn & FP", "admin script, updater,", "macro hợp lệ"]),
}
# (from point, to point, label, label position)
EDGES = [
    ((260, 320), (400, 52), "injection", (330, 182)),
    ((260, 320), (400, 132), "script / fileless", (330, 222)),
    ((260, 320), (400, 212), "LOLBin", (330, 262)),
    ((260, 320), (400, 292), "né", (330, 302)),
    ((260, 320), (400, 432), "vẫn chạm", (330, 372)),
    ((660, 432), (720, 432), "", None),
    ((960, 432), (1030, 432), "", None),
    ((1270, 432), (1350, 432), "vài path hiếm", (1310, 392)),
    ((1470, 400), (1470, 310), "", None),
    ((1470, 226), (1470, 134), "", None),
    ((840, 464), (840, 540), "KHÔNG thấy", (840, 508)),
    ((980, 582), (1040, 582), "", None),
]


def concept_map() -> None:
    font = "Noto Sans, DejaVu Sans, sans-serif"
    out = [
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1610 636" width="1610" height="636">',
        (
            '<defs><marker id="a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
            'orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#5b6675"/></marker></defs>'
        ),
        f'<g font-family="{font}">',
    ]
    for (x1, y1), (x2, y2), _, _ in EDGES:
        out.append(
            f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="#5b6675" '
            'stroke-width="2" marker-end="url(#a)"/>'
        )
    for _, _, label, pos in EDGES:
        if label and pos:
            out.append(
                f'<text x="{pos[0]}" y="{pos[1]}" font-size="17" font-style="italic" fill="#5b6675" '
                'text-anchor="middle" stroke="#ffffff" stroke-width="5" paint-order="stroke">'
                f"{html.escape(label)}</text>"
            )
    for x, y, w, h, style, lines in NODES.values():
        fill, stroke, color = STYLE[style]
        out.append(
            f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" fill="{fill}" '
            f'stroke="{stroke}" stroke-width="2"/>'
        )
        step = 22
        top = y + h / 2 - (len(lines) - 1) * step / 2 + 6
        for i, line in enumerate(lines):
            weight = "700" if i == 0 else "400"
            size = 21 if i == 0 else 17
            out.append(
                f'<text x="{x + w / 2}" y="{top + i * step}" font-size="{size}" font-weight="{weight}" '
                f'fill="{color}" text-anchor="middle">{html.escape(line)}</text>'
            )
    legend = [("threat", "Hành vi tấn công"), ("core", "Pipeline phát hiện"), ("gap", "Điểm mù / giới hạn")]
    for i, (style, text) in enumerate(legend):
        fill, stroke, _ = STYLE[style]
        y = 40 + i * 38
        out.append(f'<rect x="760" y="{y}" width="30" height="22" rx="5" fill="{fill}" stroke="{stroke}" stroke-width="2"/>')
        out.append(f'<text x="802" y="{y + 17}" font-size="19" fill="#1c2530">{text}</text>')
    out.append("</g></svg>")
    (OUT / "concept-map.svg").write_text("\n".join(out), encoding="utf-8")


if __name__ == "__main__":
    main_chart()
    seed_chart()
    noise_chart()
    concept_map()
    print("wrote", sorted(p.name for p in OUT.iterdir()))
