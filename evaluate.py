"""Reproduce the fixed PhiUSIIL baseline using the existing offline detector."""

import argparse
from hashlib import file_digest
from importlib.metadata import version
import json
from pathlib import Path
import platform
from tempfile import TemporaryDirectory

import pandas as pd
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score

from dataset_utils import assign_partitions, load_dataset, select_sample
from detector import analyze_url_baseline as analyze_url
from evaluation_figures import save_figures


DATASET = Path("datasets/raw/PhiUSIIL_Phishing_URL_Dataset.csv")
THRESHOLDS = (30, 60)  # Prespecified before inspecting either partition's scores.


def fingerprint(path: Path) -> str:
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def score_urls(selected: pd.DataFrame) -> pd.DataFrame:
    records = []
    for row in selected.itertuples():
        result = analyze_url(row.URL)
        error = result["error"]
        score = result["risk_score"]
        records.append({
            "source_record": row.source_record, "group_id": row.group_id, "partition": row.partition,
            "label": row.label, "valid": error is None, "validation_error": error,
            "risk_level": result["risk_level"], "risk_score": score,
            "triggered_rules": [rule["rule_id"] for rule in result["triggered_rules"]],
            "scheme": result["scheme"], "root_path": result["path"] in ("", "/") if error is None else None,
            **{f"flagged_{t}": score >= t if score is not None else None for t in THRESHOLDS},
        })
    return pd.DataFrame(records).astype({"risk_score": "Int64"})


def metrics(records: pd.DataFrame, threshold: int) -> dict:
    valid = records.loc[records.valid]
    positive = valid.label.eq(0).to_numpy(dtype=bool)
    flagged = valid.risk_score.ge(threshold).to_numpy(dtype=bool)
    matrix = confusion_matrix(positive, flagged, labels=[False, True]) if len(valid) else [[0, 0], [0, 0]]
    (tn, fp), (fn, tp) = [[int(x) for x in row] for row in matrix]
    return {
        "threshold": threshold, "selected": len(records), "evaluated": len(valid),
        "accuracy": float(accuracy_score(positive, flagged)) if len(valid) else None,
        "precision": float(precision_score(positive, flagged)) if tp + fp else None,
        "recall": float(recall_score(positive, flagged)) if tp + fn else None,
        "f1": float(f1_score(positive, flagged)) if 2 * tp + fp + fn else None,
        "fpr": fp / (fp + tn) if fp + tn else None,
        "fnr": fn / (fn + tp) if fn + tp else None,
        "tp": tp, "tn": tn, "fp": fp, "fn": fn,
        "confusion_matrix": [[tn, fp], [fn, tp]],
    }


def rule_counts(records: pd.DataFrame) -> pd.DataFrame:
    counts = pd.DataFrame({"rule_id": [f"R{i:02d}" for i in range(1, 9)]})
    for label, name in ((0, "phishing"), (1, "legitimate")):
        fired = records.loc[records.valid & records.label.eq(label), "triggered_rules"].explode()
        counts[name] = counts.rule_id.map(fired.value_counts()).fillna(0).astype(int)
    return counts


def percent(value: float | None) -> str:
    return "undefined" if value is None else f"{value:.2%}"


def report(summary: dict, records: pd.DataFrame, frequencies: pd.DataFrame, focus: str) -> str:
    q = summary["quality"]
    lines = [
        "# PhiUSIIL URL-only baseline", "",
        f"Seed {summary['seed']}. Source CSV SHA-256 \x60{summary['dataset_sha256']}\x60. "
        "UCI labels phishing as 0 and legitimate as 1. Phishing is the metric-positive class.",
        "", "## Dataset and coverage", "",
        f"Loaded {q['loaded']:,} records ({q['original_phishing']:,} phishing, "
        f"{q['original_legitimate']:,} legitimate). Removed {q['removed_total']:,} records. "
        f"{q['eligible']:,} distinct labeled URLs remained. Of those, {q['parse_rejected']:,} "
        "failed URL validation during partition assignment.",
        "", f"Raw columns contained {q['missing_url']:,} blank URLs, {q['missing_label']:,} "
        f"blank labels, and {q['unsupported_label']:,} unsupported labels. Among labeled "
        f"nonblank URLs, {q['duplicate_url_groups']:,} keys repeated and "
        f"{q['conflicting_url_groups']:,} keys had conflicting labels. The exclusion ledger "
        "identifies each removed record.",
        "", "Groups were assigned to an approximately 80/20 development/test split before "
        "selection, using the registrable domain or normalized host for valid inputs. "
        f"The scoring run selected {summary['selected']:,} eligible records. Validation "
        "coverage divides scored URLs by selected URLs within each partition and class.",
        "", "| Partition / actual label | Selected | Scored | Rejected | Coverage |",
        "|---|---:|---:|---:|---:|",
    ]
    for entry in summary["coverage"]:
        lines.append(f"| {entry['partition']} / {entry['actual']} | {entry['selected']} | "
                     f"{entry['scored']} | {entry['rejected']} | {percent(entry['coverage'])} |")
    lines.extend(["", "## Classification performance", "",
                  "A score at or above the cutoff flags a URL. Both cutoffs were fixed before "
                  "scoring. Accuracy divides correct predictions by all scored records. Precision "
                  "uses all flagged records as its denominator. Recall and FNR use actual phishing "
                  "records. FPR uses actual legitimate records. F1 equals 2TP / (2TP + FP + FN). "
                  "Rates with zero denominators are undefined.", "",
                  "| Partition | Cutoff | Scored | TP | TN | FP | FN | Accuracy | Precision | Recall | F1 | FPR | FNR |",
                  "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"])
    for m in summary["metrics"]:
        fields = [m[k] for k in ("partition", "threshold", "evaluated", "tp", "tn", "fp", "fn")]
        fields += [percent(m[k]) for k in ("accuracy", "precision", "recall", "f1", "fpr", "fnr")]
        lines.append("| " + " | ".join(map(str, fields)) + " |")
    lines.extend(["", f"## Error analysis on the {focus} partition", "",
                  "The following counts use the primary cutoff of 30. Source record numbers "
                  "identify examples in the original CSV, counting data records from 1.", ""])
    valid = records.loc[records.partition.eq(focus) & records.valid]
    lines.extend(["| Actual class | Scored | HTTPS | Empty or root path | Zero triggered rules |",
                  "|---|---:|---:|---:|---:|"])
    for label, actual in ((0, "Phishing"), (1, "Legitimate")):
        group = valid.loc[valid.label.eq(label)]
        lines.append(f"| {actual} | {len(group)} | {group.scheme.eq('https').sum()} | "
                     f"{group.root_path.sum()} | {group.triggered_rules.str.len().eq(0).sum()} |")
    lines.append("")
    for name, group in [
        ("Missed phishing", valid.loc[valid.label.eq(0) & valid.risk_score.lt(30)]),
        ("Flagged legitimate", valid.loc[valid.label.eq(1) & valid.risk_score.ge(30)]),
    ]:
        lines.append(f"### {name} ({len(group):,})")
        lines.append("")
        if group.empty:
            lines.extend(["This partition contained zero such cases.", ""])
            continue
        fired = group.triggered_rules.explode().value_counts()
        common = ", ".join(f"{rule} ({n})" for rule, n in fired.head(3).items()) or "none"
        http_only = group.triggered_rules.map(lambda rules: rules == ["R01"]).sum()
        lines.extend([f"{group.risk_score.eq(0).sum()} had score zero, "
                      f"{http_only} triggered only the HTTP rule, "
                      f"{group.scheme.eq('https').sum()} used HTTPS, and {group.root_path.sum()} "
                      f"had an empty or root path. Most frequent triggered rules were {common}.",
                      "", "| Source record | Score | Rule IDs |", "|---:|---:|---|"])
        for row in group.head(5).itertuples():
            lines.append(f"| {row.source_record} | {row.risk_score} | {', '.join(row.triggered_rules) or 'none'} |")
        lines.append("")
    top = frequencies.loc[frequencies.partition.eq(focus)].copy()
    top["total"] = top.phishing + top.legitimate
    common = ", ".join(f"{r.rule_id} ({r.total})" for r in top.nlargest(3, "total").itertuples() if r.total)
    lines.extend([f"The most frequent rules across scored URLs in this partition were {common or 'none'}.",
                  "", "## Interpretation", "",
                  "URL text alone provides limited evidence about page intent. Dataset collection "
                  "and class balance affect the measured results, particularly precision. Invalid "
                  "inputs count toward coverage only. The two cutoffs are operating choices on an "
                  "uncalibrated score. Error patterns describe this sample and cannot establish causality.",
                  "", "For subsequent work, examine individual and combined rule contributions and "
                  "compare precision–recall tradeoffs on development data. Reserve fresh labeled "
                  "data for independent confirmation after using these results to guide revisions.",
                  "", "Arvind Prasad and Shalini Chandra (2024), PhiUSIIL "
                  "Phishing URL (Website), UCI Machine Learning Repository, CC BY 4.0. "
                  "[Dataset record](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset)."])
    return "\n".join(lines) + "\n"


def run(dataset: Path, output: Path, per_class: int | None = 2000, seed: int = 42,
        development_only: bool = False) -> dict:
    rows, audit, quality = load_dataset(dataset)
    pool = assign_partitions(rows, seed)
    rejected = pool.loc[pool.validation_error.notna()]
    quality.update(parse_rejected=len(rejected), parse_accepted=len(pool) - len(rejected),
                   parser_errors=rejected.validation_error.value_counts().to_dict())
    selected = select_sample(pool, per_class, seed, development_only)
    expected = ["development"] if development_only else ["development", "test"]
    if set(selected.partition) != set(expected):
        raise ValueError("A required partition is empty. Check the number of distinct groups.")
    records = score_urls(selected)
    coverage, results, counts = [], [], []
    for partition in expected:
        subset = records.loc[records.partition.eq(partition)]
        for label, name in ((0, "phishing"), (1, "legitimate")):
            group = subset.loc[subset.label.eq(label)]
            n = int(group.valid.sum())
            coverage.append(dict(partition=partition, actual=name, selected=len(group), scored=n,
                                 rejected=len(group) - n, coverage=n / len(group) if len(group) else None))
        results.extend(dict(partition=partition, **metrics(subset, t)) for t in THRESHOLDS)
        counts.append(rule_counts(subset).assign(partition=partition))
    frequencies = pd.concat(counts)
    focus = expected[-1]
    primary = next(m for m in results if m["partition"] == focus and m["threshold"] == 30)
    base = Path(__file__).resolve().parent
    summary = {
        "dataset_sha256": fingerprint(dataset), "seed": seed, "per_class": per_class,
        "development_only": development_only, "figure_partition": focus, "quality": quality,
        "eligible_by_partition_and_label": pool.groupby(["partition", "label"]).size()
            .rename("count").reset_index().to_dict("records"),
        "selected": len(records), "not_selected": len(pool) - len(records),
        "selected_groups_by_partition": selected.groupby("partition").group_id.nunique().to_dict(),
        "scored": int(records.valid.sum()), "rejected": int((~records.valid).sum()),
        "coverage": coverage, "metrics": results, "matrix_order": ["legitimate", "phishing"],
        "python": platform.python_version(),
        "packages": {name: version(name) for name in
                     ("numpy", "pandas", "scikit-learn", "matplotlib", "idna", "tldextract")},
        "source_sha256": {name: fingerprint(base / name) for name in
                          ("detector.py", "config.py", "url_features.py", "evaluate.py",
                           "dataset_utils.py", "evaluation_figures.py")},
    }
    output.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output) as temp:
        stage = Path(temp)
        audit.to_csv(stage / "removed_records.csv", index=False, columns=["source_record", "reason"])
        rejected.to_csv(stage / "validation_rejections.csv", index=False,
                        columns=["source_record", "label", "partition", "validation_error"])
        records.to_json(stage / "predictions.jsonl", orient="records", lines=True)
        frequencies.to_csv(stage / "rule_counts.csv", index=False)
        pd.DataFrame(results).drop(columns="confusion_matrix").to_csv(stage / "metrics.csv", index=False)
        save_figures(records.loc[records.partition.eq(focus)], primary,
                     frequencies.loc[frequencies.partition.eq(focus)], stage, focus)
        (stage / "report.md").write_text(report(summary, records, frequencies, focus), encoding="utf-8")
        (stage / "summary.json").write_text(json.dumps(summary, indent=2, allow_nan=False), encoding="utf-8")
        for item in stage.iterdir():
            item.replace(output / item.name)
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=DATASET)
    parser.add_argument("--output-dir", type=Path)
    size = parser.add_mutually_exclusive_group()
    size.add_argument("--per-class", type=int, default=2000)
    size.add_argument("--full", action="store_true")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--development-only", action="store_true")
    args = parser.parse_args()
    mode = "full" if args.full else f"sample-{args.per_class}"
    name = f"{mode}-seed-{args.seed}" + ("-development" if args.development_only else "")
    output = args.output_dir or Path("results/evaluation/baseline-replays") / name
    if output.resolve() == Path("results/evaluation/sample-2000-seed-42").resolve():
        parser.error("The archived Phase 4 baseline has a dedicated directory. Select another output path.")
    try:
        summary = run(args.dataset, output, None if args.full else args.per_class,
                      args.seed, args.development_only)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Evaluation failed: {exc}\n")
    print(f"Scored {summary['scored']} of {summary['selected']} selected URLs. Report: {output / 'report.md'}")


if __name__ == "__main__":
    main()
