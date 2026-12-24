#!/usr/bin/env python3
"""Ablation bar chart for the TriGuard paper (RQ3).

Single horizontal bar chart of F1 for the full model and every ablation variant,
with the CodeQL baseline drawn as a reference line. Variants are ordered by F1 so
the gap from Full reads top-to-bottom at a glance. Run from the repo root:

    python3 scripts/plot_ablation.py
"""
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

matplotlib.rcParams.update({
    "pdf.fonttype": 42,
    "ps.fonttype": 42,
    "font.family": "serif",
    "font.size": 7,
    "axes.titlesize": 7,
    "axes.labelsize": 7,
    "xtick.labelsize": 6.5,
    "ytick.labelsize": 7,
})

OUT = "ablation.pdf"
BASE_F1 = 84.20  # CodeQL baseline

# (label, F1) ordered by F1 descending -> Full on top, gap from Full reads downward.
DATA = [
    ("Full",       99.40),
    ("w/o M–O", 96.74),
    ("w/o I–O", 94.65),
    ("M–O Only", 87.30),
    ("I–O Only", 84.19),
    ("I–M Only", 68.37),
]

COLOR_FULL = "#2E7D32"   # proposed method, highlighted
COLOR_ABL  = "#A5D6A7"   # ablation variants
COLOR_BASE = "#C62828"   # baseline reference


def main(out=OUT):
    labels = [d[0] for d in DATA]
    vals = [d[1] for d in DATA]
    y = list(range(len(DATA)))

    _, ax = plt.subplots(figsize=(3.45, 2.05))
    colors = [COLOR_FULL] + [COLOR_ABL] * (len(DATA) - 1)
    ax.barh(y, vals, color=colors, height=0.66, zorder=3)

    # baseline reference line + label
    ax.axvline(BASE_F1, color=COLOR_BASE, ls="--", lw=1.0, zorder=2)
    ax.text(BASE_F1, -0.55, f"CodeQL baseline {BASE_F1:.2f}",
            color=COLOR_BASE, fontsize=6, ha="center", va="bottom")

    # F1 value at the end of each bar
    for yi, v in zip(y, vals):
        ax.text(v + 0.4, yi, f"{v:.2f}", va="center", ha="left", fontsize=6.5)

    ax.set_yticks(y)
    ax.set_yticklabels(labels)
    ax.invert_yaxis()                 # Full at the top
    ax.set_xlim(60, 103)
    ax.set_xlabel("F1 (%)")
    ax.set_axisbelow(True)
    ax.xaxis.grid(True, ls=":", lw=0.5, color="#cccccc")
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)

    plt.tight_layout()
    plt.savefig(out, format="pdf")
    plt.savefig(out.replace(".pdf", ".png"), format="png", dpi=200)
    print("saved", out)
    plt.close()


if __name__ == "__main__":
    main()
