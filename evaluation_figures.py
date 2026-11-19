"""Publication figures for one partition of the fixed PhiUSIIL baseline."""

from pathlib import Path

import numpy as np
import pandas as pd
from matplotlib.figure import Figure


def save_figures(records: pd.DataFrame, primary: dict, frequencies: pd.DataFrame,
                 folder: Path, partition: str) -> None:
    valid = records.loc[records.valid]
    subtitle = f"{partition.title()} partition  ·  {len(valid):,} scored URLs"
    colors = ("#b54d31", "#25637b")
    classes = ("Phishing", "Legitimate")

    def chart(title: str):
        fig = Figure(figsize=(8.6, 5.4), layout="constrained")
        ax = fig.subplots()
        fig.suptitle(title, fontsize=18, fontweight="bold")
        ax.set_title(subtitle, fontsize=11, color="#425467", pad=14)
        return fig, ax

    fig, ax = chart("Confusion matrix at score ≥ 30")
    matrix = np.array(primary["confusion_matrix"])
    ax.imshow(matrix, cmap="Blues", vmin=0, vmax=max(matrix.max(), 1))
    for (row, col), count in np.ndenumerate(matrix):
        ax.text(col, row, f"{count:,}", ha="center", va="center", fontsize=17,
                color="white" if count > matrix.max() * 0.55 else "#162a3c")
    ax.set_xticks([0, 1], ["Unflagged", "Flagged"])
    ax.set_yticks([0, 1], ["Legitimate", "Phishing"])
    ax.set(xlabel="Prediction", ylabel="Dataset label")
    fig.savefig(folder / "confusion_matrix.png", dpi=220)

    fig, ax = chart("Risk scores by dataset label")
    edges = np.arange(-2.5, 103, 5)
    for label, (name, color) in enumerate(zip(classes, colors)):
        scores = valid.loc[valid.label.eq(label), "risk_score"].astype(int)
        ax.hist(scores, bins=edges, histtype="step", linewidth=2.2, label=name, color=color,
                linestyle="-" if label == 0 else "--")
    for cutoff in (30, 60):
        ax.axvline(cutoff, color="#596673", linestyle=":", linewidth=1)
    ax.set(xlim=(-3, 103), xlabel="Heuristic score (5-point bins)", ylabel="URLs")
    ax.legend(frameon=False)
    fig.savefig(folder / "risk_scores.png", dpi=220)

    fig, ax = chart("Risk classifications by dataset label")
    levels = ["Low Risk", "Suspicious", "High Risk"]
    for label, (name, color) in enumerate(zip(classes, colors)):
        counts = valid.loc[valid.label.eq(label), "risk_level"].value_counts()
        bars = ax.bar(np.arange(3) + (label - .5) * .38, counts.reindex(levels, fill_value=0),
                      width=.38, label=name, color=color)
        ax.bar_label(bars, padding=3)
    ax.set_xticks(range(3), levels)
    ax.set_ylabel("URLs")
    ax.margins(y=.15)
    ax.legend(frameon=False)
    fig.savefig(folder / "risk_levels.png", dpi=220)

    fig, ax = chart("Detection rule frequency")
    for label, (name, color) in enumerate(zip(classes, colors)):
        col = name.lower()
        ax.barh(np.arange(len(frequencies)) + (label - .5) * .38, frequencies[col],
                height=.38, label=name, color=color)
    ax.set_yticks(range(len(frequencies)), frequencies.rule_id)
    ax.invert_yaxis()
    ax.set_xlabel("URLs triggering each rule")
    ax.legend(frameon=False)
    fig.savefig(folder / "rule_frequency.png", dpi=220)
