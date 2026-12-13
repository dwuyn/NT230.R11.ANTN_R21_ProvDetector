"""Render the charts used in slides.md into slides/img/.

Main-table numbers are read from experiments/results/*.json; seed-variance and
noise numbers are copied from seed-variance.md and robustness.md.
"""
from __future__ import annotations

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


if __name__ == "__main__":
    main_chart()
    seed_chart()
    noise_chart()
    print("wrote", sorted(p.name for p in OUT.glob("*.png")))
