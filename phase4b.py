"""Offline, group-separated Phase 4B experiments. See PHASE4B.md for the protocol."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from math import log2
from pathlib import Path
import re
from urllib.parse import urlsplit

import pandas as pd

from dataset_utils import assign_partitions, load_dataset
from detector import analyze_url_baseline, analyze_url_phase4b
from evaluate import DATASET, fingerprint, metrics
from url_features import parse_url


OUTPUT = Path("results/evaluation/phase4b")
PHIUSIIL_HASH = "a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6"


def inner_partition(group_id: str) -> str:
    digest = sha256(f"phase4b-2026\0{group_id}".encode()).digest()
    return "validation" if int.from_bytes(digest[:8], "big") < 2**64 // 5 else "explore"


def development_rows(dataset: Path, stage: str) -> pd.DataFrame:
    if fingerprint(dataset) != PHIUSIIL_HASH:
        raise ValueError("Development experiments require the original Phase 4 CSV fingerprint.")
    eligible, _, _ = load_dataset(dataset)
    pool = assign_partitions(eligible, 42)
    dev = pool.loc[pool.partition.eq("development")].copy()
    dev["inner"] = dev.group_id.map(inner_partition)
    return dev.loc[dev.inner.eq(stage)]


def lexical_measurements(url: str) -> dict:
    f = parse_url(url)
    # Exclude IPs, undecodable ownership boundaries, and IDNA A-labels from lexical tests.
    label = f.domain_label if f.registered_domain and not f.domain_label.startswith("xn--") else ""
    frequencies = Counter(label)
    entropy = -sum((n / len(label)) * log2(n / len(label)) for n in frequencies.values())
    port = urlsplit(f.url).port
    return {
        "length": len(label), "hyphens": label.count("-"), "digits": sum(c.isdigit() for c in label),
        "has_letter": any(c.isalpha() for c in label),
        "entropy": entropy, "url_length": f.url_length,
        "depth": len(f.subdomain.split(".")) if f.subdomain else 0,
        "http": f.scheme == "http", "root": f.path in ("", "/"), "has_query": bool(f.query),
        "embedded_url": any(v.lower().startswith(("http://", "https://")) for _, v in f.query_parameters),
        "unusual_port": port is not None and port != (80 if f.scheme == "http" else 443),
        "shortener": f.hostname in {"bit.ly", "t.co", "tinyurl.com", "is.gd"},
        "brand_action": bool(re.search(r"(?:paypal|microsoft|google|apple)[-]?(?:login|verify|account)", label)),
    }


def candidate_masks(x: pd.DataFrame) -> dict[str, pd.Series]:
    masks = {}
    for length, digits, hyphens in ((16, 3, 1), (20, 4, 2), (24, 4, 2)):
        votes = (x.length.ge(length).astype(int) + x.digits.ge(digits).astype(int)
                 + x.hyphens.ge(hyphens).astype(int))
        masks[f"two_of_{length}_{digits}_{hyphens}"] = votes.ge(2)
    masks["entropy_and_structure"] = x.entropy.ge(3.5) & (x.digits.ge(3) | x.hyphens.ge(2))
    masks["long_high_entropy"] = x.length.ge(20) & x.entropy.ge(3.7)
    masks["digit_heavy"] = x.has_letter & x.digits.ge(4) & (4 * x.digits).ge(x.length)
    masks["long_segmented"] = x.length.ge(16) & x.hyphens.ge(2)
    masks["digit_heavy_or_long_segmented"] = masks["digit_heavy"] | masks["long_segmented"]
    return masks


def explore(rows: pd.DataFrame, output: Path) -> None:
    examples = []
    rejected = 0
    for r in rows.itertuples():
        baseline = analyze_url_baseline(r.URL)
        if baseline["error"]:
            rejected += 1
            continue
        ids = [rule["rule_id"] for rule in baseline["triggered_rules"]]
        examples.append(dict(label=r.label, group_id=r.group_id, risk_score=baseline["risk_score"],
                             valid=True, rules=" ".join(ids), **lexical_measurements(r.URL)))
    x = pd.DataFrame(examples)
    masks = candidate_masks(x)
    indicators = {
        **{f"R{n:02d}": x.rules.str.contains(f"R{n:02d}", regex=False) for n in range(1, 9)},
        "no_rules": x.rules.eq(""), "http_only": x.rules.eq("R01"),
        "root": x.root, "any_query": x.has_query, "embedded_url": x.embedded_url,
        "unusual_port": x.unusual_port, "shortener": x.shortener, "brand_action": x.brand_action,
        "length_20": x.length.ge(20), "hyphens_2": x.hyphens.ge(2), "digits_4": x.digits.ge(4),
        "entropy_3.5": x.entropy.ge(3.5), "url_length_80": x.url_length.gt(80),
        "subdomains_over_2": x.depth.gt(2), **masks,
    }
    profile = []
    for label, group in x.groupby("label"):
        for name, hit in indicators.items():
            profile.append(dict(label=label, indicator=name, matched=int(hit.loc[group.index].sum()),
                                scored=len(group)))
    variants = []
    scoring = x[["label", "valid", "risk_score"]].copy()
    for name, hit in {"baseline": x.valid & False, **masks}.items():
        for weight in ((0,) if name == "baseline" else (15, 25, 30)):
            scoring["risk_score"] = (x.risk_score + weight * hit).clip(upper=100)
            for cutoff in (25, 30, 40):
                m = metrics(scoring, cutoff)
                flags = scoring.risk_score.ge(cutoff) & x.label.eq(0)
                group_recall = flags[x.label.eq(0)].groupby(x.group_id[x.label.eq(0)]).mean().mean()
                variants.append(dict(candidate=name, weight=weight, group_recall=group_recall, **m))
    output.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(variants).drop(columns="confusion_matrix").to_csv(output / "candidates.csv", index=False)
    pd.DataFrame(profile).to_csv(output / "discovery_counts.csv", index=False)
    print(f"Exploration scored {len(x)} URLs in {x.group_id.nunique()} groups; {rejected} rejected.")


def independent_rows(dataset: Path, reference: Path) -> tuple[pd.DataFrame, dict]:
    if fingerprint(reference) != PHIUSIIL_HASH:
        raise ValueError("Overlap screening requires the original PhiUSIIL reference CSV.")
    if fingerprint(dataset) == PHIUSIIL_HASH:
        raise ValueError("An independent evaluation requires a different corpus.")
    original, _, _ = load_dataset(reference)
    known = set(assign_partitions(original, 42).group_id)
    clean, _, quality = load_dataset(dataset)
    pool = assign_partitions(clean, 42)
    overlap = pool.group_id.isin(known)
    return pool.loc[~overlap], {"overlapping_rows_excluded": int(overlap.sum()), "quality": quality}


def compare(rows: pd.DataFrame, output: Path, stage: str, dataset: Path, audit: dict) -> None:
    """Run only the two fixed production profiles on identical rows, without selection."""
    if rows.empty:
        raise ValueError("No eligible records for comparison.")
    records = []
    for row in rows.itertuples():
        for profile, analyze in (("baseline", analyze_url_baseline), ("improved", analyze_url_phase4b)):
            result = analyze(row.URL)
            codes = [rule["rule_id"] for rule in result["triggered_rules"]]
            records.append({
                "source_record": row.source_record, "group_id": row.group_id, "profile": profile,
                "label": row.label, "valid": result["error"] is None, "error": result["error"],
                "risk_score": result["risk_score"], "risk_level": result["risk_level"],
                "rule_ids": ",".join(codes) or "none",
                "root": result["path"] in ("", "/"), "scheme": result["scheme"],
            })
    frame = pd.DataFrame(records)
    output.mkdir(parents=True, exist_ok=True)
    frame.to_csv(output / "paired_records.csv", index=False)
    results, errors, distributions = [], [], []
    for profile, part in frame.groupby("profile"):
        valid = part.loc[part.valid]
        for cutoff in (30, 60):
            m = metrics(part, cutoff)
            results.append(dict(profile=profile, **m))
        for label, group in valid.groupby("label"):
            flagged = group.risk_score.ge(30)
            wrong = group.loc[~flagged if label == 0 else flagged]
            errors.append({
                "profile": profile, "error": "FN" if label == 0 else "FP", "count": len(wrong),
                "distinct_groups": wrong.group_id.nunique(), "root_path": int(wrong.root.sum()),
                "https": int(wrong.scheme.eq("https").sum()),
                "rule_combinations": wrong.rule_ids.value_counts().to_dict(),
                "first_source_records": wrong.source_record.head(5).tolist(),
                "domain_macro_flag_rate": float(flagged.groupby(group.group_id).mean().mean()),
            })
            for score, count in group.risk_score.value_counts().sort_index().items():
                distributions.append(dict(profile=profile, label=label, score=int(score), urls=count))
    pd.DataFrame(distributions).to_csv(output / "score_distribution.csv", index=False)
    summary = {
        "stage": stage, "dataset_sha256": fingerprint(dataset), "rows": len(rows),
        "groups": rows.group_id.nunique(), "by_label": rows.label.value_counts().to_dict(),
        "rejected": int(rows.validation_error.notna().sum()),
        "code_sha256": {name: fingerprint(Path(__file__).with_name(name))
                        for name in ("detector.py", "config.py", "url_features.py", "phase4b.py")},
        "audit": audit, "metrics": results, "errors": errors,
    }
    (output / "comparison.json").write_text(json.dumps(summary, indent=2, allow_nan=False), encoding="utf-8")
    print(pd.DataFrame(results)[["profile", "threshold", "tp", "fp", "tn", "fn", "recall", "fpr"]]
          .to_string(index=False))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=("explore", "validation", "external"))
    parser.add_argument("--dataset", type=Path)
    parser.add_argument("--reference", type=Path, default=DATASET,
                        help="Original PhiUSIIL CSV for external group-overlap screening.")
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args()
    if args.stage == "external" and not args.dataset:
        parser.error("External evaluation requires --dataset with URL,label columns (0 = phishing).")
    dataset = args.dataset or DATASET
    if args.stage == "explore":
        results = [args.output / "candidates.csv", args.output / "discovery_counts.csv"]
    elif args.stage == "validation":
        results = [args.output / "validation"]
    else:
        results = [args.output / ("external-" + fingerprint(dataset)[:16])]
    for path in results:
        if path.exists():
            parser.error(f"Results already exist at {path}. Choose a fresh --output directory.")
    if args.stage == "external":
        rows, audit = independent_rows(dataset, args.reference)
        compare(rows, results[0], "external", dataset, audit)
    else:
        rows = development_rows(dataset, args.stage)
        if args.stage == "explore":
            explore(rows, args.output)
        else:
            compare(rows, results[0], "development validation", dataset, {"outer_seed": 42})


if __name__ == "__main__":
    main()
