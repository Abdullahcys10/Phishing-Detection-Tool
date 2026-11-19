"""Aggregate paired external predictions without exposing submitted URLs."""

import json

from matplotlib.figure import Figure
import numpy as np
import pandas as pd

from evaluate import metrics, percent
from url_features import parse_url, URLValidationError


def characteristics(url):
    try:
        f = parse_url(url)
    except URLValidationError:
        return ("unparsed",) * 4
    return (f.scheme, "root" if f.path in ("", "/") else "non-root",
            "present" if f.query else "absent", "over 120" if f.url_length > 120 else "up to 120")


def summarize(frame):
    results = []
    for profile, part in frame.groupby("profile"):
        for axis in ("overall", "source", "protocol", "path", "query", "length"):
            groups = [("all", part)] if axis == "overall" else part.groupby(axis)
            for level, group in groups:
                for cutoff in (30, 60):
                    result = metrics(group, cutoff)
                    results.append(dict(profile=profile, axis=axis, level=level,
                                        groups=group.group_id.nunique(), coverage=result["evaluated"]/len(group),
                                        **result))
    return results


def clustered_intervals(frame):
    """Resample groups within each true class, using identical draws for the two profiles."""
    rng = np.random.default_rng(502)
    intervals = []
    for label, name in ((0, "recall"), (1, "fpr")):
        rows = frame.loc[frame.label.eq(label)].copy()
        rows["flag"] = rows.valid & rows.risk_score.ge(30)
        totals = rows.groupby(["group_id", "profile"])[["flag", "valid"]].sum().unstack("profile")
        groups = totals.to_numpy(dtype=float)
        if not len(groups):
            continue
        # Each group contributes its actual number of URLs every time it is drawn.
        estimates = []
        for _ in range(50):
            indices = rng.integers(len(groups), size=(100, len(groups)))
            sums = groups[indices].sum(axis=1)
            rates = {}
            for profile in ("baseline", "improved"):
                hits = sums[:, totals.columns.get_loc(("flag", profile))]
                valid = sums[:, totals.columns.get_loc(("valid", profile))]
                rates[profile] = np.divide(hits, valid, where=valid > 0, out=np.full(100, np.nan))
            estimates.extend(zip(rates["improved"], rates["improved"] - rates["baseline"]))
        for col, quantity in enumerate(("improved", "improved_minus_baseline")):
            sample = np.asarray(estimates)[:, col]
            finite = sample[np.isfinite(sample)]
            lo, hi = np.quantile(finite, [.025, .975]).tolist() if len(finite) else (None, None)
            intervals.append(dict(metric=name, quantity=quantity, lower=lo, upper=hi,
                                  groups=len(groups), usable_replicates=len(finite)))
    return intervals


def charts(frame, overall, folder):
    fig = Figure(figsize=(10, 5.4), layout="constrained")
    axes = fig.subplots(1, 2, sharey=True)
    keys = ["recall", "fpr", "precision", "f1"]
    y = np.arange(len(keys))
    for ax, cutoff in zip(axes, (30, 60)):
        for offset, profile, color in ((-.18, "baseline", "#526d82"), (.18, "improved", "#007d76")):
            row = next(r for r in overall if r["profile"] == profile and r["threshold"] == cutoff)
            values = [100 * row[k] if row[k] is not None else np.nan for k in keys]
            ax.barh(y + offset, values, height=.32, label=profile.title(), color=color)
            for pos, value in zip(y + offset, values):
                ax.text(min(value + 1, 100) if np.isfinite(value) else 1, pos,
                        f"{value:.1f}" if np.isfinite(value) else "n/a", va="center", fontsize=9)
        ax.set(title=f"Threshold ≥ {cutoff}", xlabel="Percent", xlim=(0, 114))
        ax.set_yticks(y, ["Recall", "False-positive rate", "Precision", "F1"])
    axes[0].invert_yaxis()
    axes[0].legend(loc="lower right")
    fig.suptitle("External URL classification at the two frozen thresholds")
    fig.savefig(folder / "operating_points.png", dpi=160)

    fig = Figure(figsize=(10, 4.8), layout="constrained")
    axes = fig.subplots(1, 2, sharey=True)
    for ax, (label, name) in zip(axes, ((0, "PhishTank"), (1, "MedlinePlus"))):
        for profile, color in (("baseline", "#526d82"), ("improved", "#007d76")):
            scores = frame.loc[frame.valid & frame.label.eq(label) & frame.profile.eq(profile), "risk_score"]
            if len(scores):
                ax.hist(scores, bins=np.arange(-2.5, 104, 5), weights=np.full(len(scores), 100 / len(scores)),
                        histtype="step", linewidth=2, color=color, label=profile.title())
        ax.set(title=name, xlabel="Risk score", xlim=(-3, 103))
        ax.legend()
    axes[0].set_ylabel("Percent of scored URLs in source")
    fig.suptitle("Score distributions on identical records")
    fig.savefig(folder / "score_distributions.png", dpi=160)


def write_report(out, selected, ledger):
    summary = json.loads((out / "comparison.json").read_text(encoding="utf-8"))
    audit = summary["audit"]
    features = selected[["source_record", "source"]].copy()
    features[["protocol", "path", "query", "length"]] = [characteristics(url) for url in selected.URL]
    frame = pd.read_csv(out / "paired_records.csv").merge(features, on="source_record", validate="many_to_one")
    results = summarize(frame)
    (out / "strata.json").write_text(json.dumps(results, indent=2, allow_nan=False), encoding="utf-8")
    overall = [r for r in results if r["axis"] == "overall"]
    intervals = clustered_intervals(frame)
    (out / "cluster_intervals.json").write_text(json.dumps(intervals, indent=2), encoding="utf-8")
    charts(frame, overall, out)

    lines = ["# Phase 4C independent external evaluation", "",
             "Phishing is positive. Both frozen engines scored the same selected URL strings offline. "
             "Performance uses scored records. Coverage divides scored by selected. Each source supplies one "
             "class, so source-specific recall or false-positive rate is more informative than source precision.",
             "", "## Sources and selection", ""]
    for source, meta in audit["sources"].items():
        lines.extend([f"- **{source}**. {meta['label_evidence']} Retrieved {meta['retrieved_at']}. "
                      f"Publisher Last-Modified: {meta.get('last_modified')}. Archive SHA-256 "
                      f"`{meta['sha256']}`. {meta['use']} [Publisher]({meta['documentation']}) · [Terms]({meta['terms']})"])
    lines.extend(["", "Counts are mutually exclusive within each source. Group screening uses the whole "
                  "PhiUSIIL corpus, including its held-out groups. See PHASE4C.md for the sampling protocol.", "",
                  "| Disposition | PhishTank | MedlinePlus |", "|---|---:|---:|"])
    counts = ledger.groupby(["reason", "source"]).size().unstack(fill_value=0)
    for reason, row in counts.iterrows():
        lines.append(f"| {reason} | {row['phishtank']:,} | {row['medlineplus']:,} |")
    lines.append(f"| **Raw records** | **{counts.phishtank.sum():,}** | **{counts.medlineplus.sum():,}** |")
    lines.extend(["", "| Source | Selected | Groups | Largest group | Non-root | With query |",
                  "|---|---:|---:|---:|---:|---:|"])
    for source, group in frame.loc[frame.profile.eq("baseline")].groupby("source"):
        lines.append(f"| {source} | {len(group):,} | {group.group_id.nunique():,} | "
                     f"{group.group_id.value_counts().max()} | {group.path.eq('non-root').sum()} | "
                     f"{group['query'].eq('present').sum()} |")
    lines.extend(["", "## Paired operating points", "",
                  "| Profile | Cutoff | TP | FP | TN | FN | Accuracy | Precision | Recall | F1 | FPR | FNR | Coverage |",
                  "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"])
    for r in overall:
        cells = [r[k] for k in ("profile", "threshold", "tp", "fp", "tn", "fn")]
        cells += [percent(r[k]) for k in ("accuracy", "precision", "recall", "f1", "fpr", "fnr", "coverage")]
        lines.append("| " + " | ".join(map(str, cells)) + " |")
    lines.extend(["", "![Threshold comparison](operating_points.png)", "",
                  "![Risk-score distributions](score_distributions.png)", "",
                  "## Sampling uncertainty and errors at 30", "",
                  "Approximate 95% percentile intervals resample whole domain groups within each class "
                  "(5,000 replicates, seed 502, paired profile draws). They describe sampling variability "
                  "conditional on these publishers and this group-diverse design. They exclude label error, "
                  "source bias and dependence across related domains.", "",
                  "| Quantity | Lower | Upper | Contributing groups |", "|---|---:|---:|---:|"])
    for entry in intervals:
        is_delta = entry["quantity"] == "improved_minus_baseline"
        unit = " pp" if is_delta else "%"
        title = ("Paired change in " if is_delta else "Improved ") + entry["metric"].upper()
        bounds = ["undefined" if entry[k] is None else f"{100*entry[k]:.2f}{unit}" for k in ("lower", "upper")]
        lines.append(f"| {title} | {bounds[0]} | {bounds[1]} | {entry['groups']} |")
    for error in summary["errors"]:
        if error["profile"] == "improved":
            common = sorted(error["rule_combinations"].items(), key=lambda pair: -pair[1])[:3]
            patterns = ", ".join(f"{name} ({count})" for name, count in common) or "none"
            lines.extend(["", f"**{error['error']}**: {error['count']} URLs across {error['distinct_groups']} "
                          f"groups. Most frequent triggered rule combinations: {patterns}."])
    lines.extend(["",
                  "## Performance by source and URL structure", "",
                  "Phish and legit denominators below count scored URLs. Undefined means a zero denominator. "
                  "The strata overlap across characteristics. strata.json includes every metric, both profiles "
                  "and thresholds, selected counts, scored counts and coverage for each stratum.", "",
                  "| Characteristic | Value | Phish | Legit | Baseline recall ≥30 | Improved recall ≥30 | Baseline FPR ≥30 | Improved FPR ≥30 |",
                  "|---|---|---:|---:|---:|---:|---:|---:|"])
    paired = {(r["profile"], r["axis"], r["level"]): r for r in results if r["threshold"] == 30}
    for (profile, axis, level), r in paired.items():
        if profile == "improved" and axis != "overall":
            b = paired["baseline", axis, level]
            lines.append(f"| {axis} | {level} | {r['tp'] + r['fn']} | {r['tn'] + r['fp']} | "
                         f"{percent(b['recall'])} | {percent(r['recall'])} | {percent(b['fpr'])} | {percent(r['fpr'])} |")
    lines.extend(["", "## Generalization", "",
                  "Precision and accuracy reflect the sampled class mix. Community-reported, still-online phishing "
                  "can differ from new or unreported campaigns. MedlinePlus editors select health resources. "
                  "This gives page-level evidence of legitimate purpose, with no independent security attestation "
                  "at retrieval. Health pages underrepresent commercial, authentication and private application traffic. "
                  "Source and class are fully confounded. Repeated domains and related campaigns limit the effective sample size.",
                  "", "Use errors here to motivate development on separate data. A future validation should cross "
                  "sources within each class, include separately reviewed task-oriented legitimate links, use a "
                  "later feed window, and exclude groups from both PhiUSIIL and this run.",
                  "", "The SHA-256 of selected.csv is `" + summary["dataset_sha256"] + "`. comparison.json "
                  "records the runtime and code digests. selection_ledger.csv joins to each raw snapshot by source "
                  "and its one-based record number. See PHASE4C.md for the replay command.", ""])
    (out / "report.md").write_text("\n".join(lines), encoding="utf-8")
