"""Aggregate the frozen external comparison. Reports and plots contain no submitted URLs."""

import json

from matplotlib.figure import Figure
import numpy as np
import pandas as pd
from scipy.stats import beta

from evaluate import metrics, percent


AXES = ("source", "protocol", "path_type", "query", "login", "search", "application", "redirect_marker",
        "number_in_url", "domain_digits", "abbreviation", "r10_pattern")


def compare_pairs(frame, cutoff, label):
    pair = frame.loc[frame.label.eq(label) & frame.profile.isin(["phase4b", "phase4d"])].pivot(
        index=["group_id", "source_record"], columns="profile", values="risk_score").dropna()
    if pair.empty:
        return dict(label=label, threshold=cutoff, paired=0, groups=0, added=0, lost=0,
                    delta=None, lower=None, upper=None, affected_groups=0, group_upper=None)
    change = pair.phase4d.ge(cutoff).astype(int) - pair.phase4b.ge(cutoff).astype(int)
    grouped = change.groupby(level="group_id").agg(["size", "sum"])
    n = len(grouped)
    affected = int(change.ne(0).groupby(level="group_id").any().sum())
    # A zero-event percentile bootstrap is degenerate. Give an exact one-sided upper
    # bound on affected-group probability as a different estimand in that case.
    lo = hi = None
    if n >= 2 and affected:
        data = grouped.to_numpy()
        rng = np.random.default_rng(502)
        draws = []
        for _ in range(50):
            counts = data[rng.integers(n, size=(100, n))].sum(axis=1)
            draws.extend(counts[:, 1] / counts[:, 0])
        lo, hi = np.quantile(draws, [.025, .975]).tolist()
    return dict(label=label, threshold=cutoff, paired=len(change), groups=n, added=int(change.gt(0).sum()),
                lost=int(change.lt(0).sum()), delta=float(change.mean()), lower=lo, upper=hi,
                affected_groups=affected, group_upper=float(beta.ppf(.95, 1, n)) if not affected else None)


def figures(overall, out):
    fig = Figure(figsize=(9, 5.9), layout="constrained")
    axes = fig.subplots(2, 3)
    for i, cutoff in enumerate((30, 60)):
        for j, profile in enumerate(("baseline", "phase4b", "phase4d")):
            r = next(m for m in overall if m["threshold"] == cutoff and m["profile"] == profile)
            ax = axes[i, j]
            cm = np.array(r["confusion_matrix"])
            ax.imshow(cm, cmap="Blues", vmin=0, vmax=max(1, cm.max()))
            for (a, b), count in np.ndenumerate(cm):
                ax.text(b, a, str(count), ha="center", va="center",
                        color="white" if count > cm.max()*.55 else "#12283c")
            ax.set(title=f"{profile} ≥{cutoff}", xticks=[0, 1], xticklabels=["Unflagged", "Flagged"],
                   yticks=[0, 1], yticklabels=["Legit", "Phish"])
    fig.suptitle("Primary sample · confusion counts among scored URLs")
    fig.savefig(out / "confusion_matrices.png", dpi=165)
    fig = Figure(figsize=(9, 4.5), layout="constrained")
    axes = fig.subplots(1, 2)
    for ax, cutoff in zip(axes, (30, 60)):
        for i, profile in enumerate(("phase4b", "phase4d")):
            r = next(m for m in overall if m["threshold"] == cutoff and m["profile"] == profile)
            vals = [100*r[k] if r[k] is not None else np.nan for k in ("recall", "fpr", "f1")]
            bars = ax.bar(np.arange(3) + (i-.5)*.38, vals, .37, label=profile,
                          color=("#516b84", "#087c76")[i])
            ax.bar_label(bars, fmt="%.1f", fontsize=8)
        ax.set(xticks=range(3), xticklabels=["Recall", "FPR", "F1"], ylim=(0, 105), title=f"Threshold ≥{cutoff}")
        ax.legend()
    axes[0].set_ylabel("Percent of metric denominator")
    fig.suptitle("Frozen profiles on the same primary URLs")
    fig.savefig(out / "operating_points.png", dpi=165)


def report(ledger, detail, out):
    main = detail.loc[detail.cohort.eq("primary")]
    dispositions = ledger.groupby(["source", "reason"]).size().rename("records")
    dispositions.to_csv(out / "quality.csv")
    aggregates = []
    for (cohort, profile), part in detail.groupby(["cohort", "profile"]):
        for axis in ("overall", *AXES):
            strata = [("all", part)] if axis == "overall" else part.groupby(axis)
            for level, group in strata:
                for t in (30, 60):
                    m = metrics(group, t)
                    aggregates.append(dict(cohort=cohort, profile=profile, axis=axis, level=str(level),
                                           groups=group.group_id.nunique(), coverage=m["evaluated"]/len(group), **m))
    overall = [r for r in aggregates if r["axis"] == "overall" and r["cohort"] == "primary"]
    paired = [dict(cohort=c, **compare_pairs(part, t, l)) for c, part in detail.groupby("cohort")
              for t in (30, 60) for l in (0, 1)]
    (out / "metrics.json").write_text(json.dumps(aggregates, indent=2, allow_nan=False), encoding="utf-8")
    (out / "paired_changes.json").write_text(json.dumps(paired, indent=2, allow_nan=False), encoding="utf-8")
    errors = []
    for (cohort, profile), part in detail.groupby(["cohort", "profile"]):
        for t in (30, 60):
            wrong = part.loc[part.valid & part.risk_score.ge(t).ne(part.label.eq(0))]
            for (label, rules), g in wrong.groupby(["label", "rule_ids"]):
                errors.append(dict(cohort=cohort, profile=profile, threshold=t, error="FN" if label==0 else "FP",
                                   rules=rules, urls=len(g), groups=g.group_id.nunique()))
    pd.DataFrame(errors).to_csv(out / "errors.csv", index=False)
    figures(overall, out)
    lines = ["# Phase 4E independent publisher comparison", "",
             "Phishing is positive. Accuracy, precision, recall, F1, FPR and FNR use scored URLs. "
             "Coverage uses all selected URLs. Confusion matrices order actual and predicted classes as "
             "legitimate first, phishing second. A zero denominator is undefined.", "",
             "| Profile | Cutoff | Scored / selected | TP | FP | TN | FN | Accuracy | Precision | Recall | F1 | FPR | FNR |",
             "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for r in overall:
        cells = [r["profile"], r["threshold"], f"{r['evaluated']} / {r['selected']}"]
        cells += [r[k] for k in ("tp", "fp", "tn", "fn")]
        cells += [percent(r[k]) for k in ("accuracy", "precision", "recall", "f1", "fpr", "fnr")]
        lines.append("| " + " | ".join(map(str, cells)) + " |")
    lines += ["", "![Confusion matrices](confusion_matrices.png)", "", "![Operating points](operating_points.png)",
              "", "## Paired decisions", "",
              "| Sample | Cutoff | Change in | Paired | Groups | Added | Lost | Net change (pp) | 95% bootstrap interval (pp) |",
              "|---|---:|---|---:|---:|---:|---:|---:|---|"]
    for r in paired:
        if not r["paired"]:
            continue
        ci = "unavailable" if r["lower"] is None else f"{100*r['lower']:.2f} to {100*r['upper']:.2f}"
        lines.append(f"| {r['cohort']} | {r['threshold']} | {'recall' if r['label']==0 else 'FPR'} | "
                     f"{r['paired']} | {r['groups']} | {r['added']} | {r['lost']} | {100*r['delta']:.2f} | {ci} |")
    lines += ["", "Intervals resample entire domain groups within actual class, using 5,000 paired draws "
              "with seed 502. If all groups have identical decisions across profiles, resampling cannot "
              "estimate uncertainty about unseen discordance. paired_changes.json gives a separate one-sided "
              "95% upper bound on the chance that an independently sampled group shows any change in that case.",
              "", "## Source and URL characteristics at 30", "",
              "Indicators of login, application and redirect workflows use URL text. A redirect marker does "
              "not verify an HTTP redirect. Abbreviation evidence requires the directory name to match an "
              "uppercase token or initials. Short alphabetic labels form a separate proxy stratum.",
              "", "| Stratum | Value | Phish | Legit | Phase 4B recall | Phase 4D recall | Phase 4B FPR | Phase 4D FPR |",
              "|---|---|---:|---:|---:|---:|---:|---:|"]
    b = {(r["axis"], r["level"]): r for r in aggregates if r["cohort"]=="primary" and
         r["profile"]=="phase4b" and r["threshold"]==30}
    for r in aggregates:
        if (r["cohort"], r["profile"], r["threshold"]) != ("primary", "phase4d", 30) or r["axis"]=="overall":
            continue
        old = b[r["axis"], r["level"]]
        lines.append(f"| {r['axis']} | {r['level']} | {r['tp']+r['fn']} | {r['tn']+r['fp']} | "
                     f"{percent(old['recall'])} | {percent(r['recall'])} | {percent(old['fpr'])} | {percent(r['fpr'])} |")
    lines += ["", "The manifest identifies the collection and archived engine hashes. quality.csv accounts for "
              "candidate dispositions. metrics.json contains source, URL-characteristic and challenge results "
              "at both thresholds. PHASE4E.md records the provenance, interpretation and replay instructions.", ""]
    (out / "report.md").write_text("\n".join(lines), encoding="utf-8")
