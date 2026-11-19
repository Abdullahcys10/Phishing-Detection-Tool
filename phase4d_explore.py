"""Screen URL-only hypotheses on the Phase 4B exploration groups."""

import argparse
from collections import Counter
import json
from math import log2
from pathlib import Path
import re
from urllib.parse import unquote

import pandas as pd

from detector import analyze_url
from detector_phase4d import CONSONANTS, TRANSITIONS
from evaluate import DATASET, fingerprint
from phase4b import development_rows
from url_features import parse_url


OUTPUT = Path("results/evaluation/phase4d")


def measurements(f):
    label = f.domain_label if f.registered_domain and not f.domain_label.startswith("xn--") else ""
    n = len(label)
    digits = sum(c.isdigit() for c in label)
    counts = Counter(label)
    path = unquote(f.path)
    segments = [s for s in path.split("/") if s]
    return dict(
        length=n, digits=digits, hyphens=label.count("-"),
        pure_numeric=bool(label) and label.isdigit(),
        hex_like=bool(re.fullmatch("[a-f0-9]+", label)) and 0 < digits < n,
        entropy=-sum((k/n)*log2(k/n) for k in counts.values()),
        consonants=max(map(len, CONSONANTS.findall(label)), default=0),
        transitions=len(TRANSITIONS.findall(label)),
        repeat=max((len(m[0]) for m in re.finditer(r"(.)\1*", label)), default=0),
        alpha=label.isalpha(), depth=len(f.subdomain.split(".")) if f.subdomain else 0,
        long_sub=max(map(len, f.subdomain.split(".")), default=0),
        disguised_domain=bool(re.search(r"(?:^|\.)(?:[a-z0-9-]+)\.(?:com|net|org)(?:\.|$)", f.subdomain)),
        url_length=f.url_length, path_segment=max(map(len, segments), default=0),
        path_depth=len(segments), embedded=any(v.casefold().startswith(("http://", "https://"))
                                                for _, v in f.query_parameters),
        encoded=bool(re.search(r"%[0-9a-f]{2}", f.path, re.I)),
        common=f.scheme == "https" and f.path in ("", "/") and not f.query,
        scheme=f.scheme, root=f.path in ("", "/"), query=bool(f.query),
    )


def candidate_masks(x):
    masks = {}
    for n in (5, 6, 7, 8):
        masks[f"consonant_run_{n}"] = x.consonants.ge(n)
    for n in (4, 5, 6):
        masks[f"repeat_{n}"] = x.repeat.ge(n)
    for n in (6, 8, 10):
        masks[f"numeric_{n}"] = x.pure_numeric & x.length.ge(n)
    for n in (3, 4, 5):
        masks[f"alternations_{n}"] = x.transitions.ge(n)
    for n in (8, 12, 16):
        masks[f"mixed_hex_{n}"] = x.hex_like & x.length.ge(n)
    for n in (16, 20, 24, 30):
        masks[f"length_{n}"] = x.length.ge(n)
    for entropy in (3.5, 3.8, 4.0):
        masks[f"entropy_{entropy}"] = x.entropy.ge(entropy)
        masks[f"entropy_{entropy}_run_4"] = x.entropy.ge(entropy) & x.consonants.ge(4)
    for n in (16, 24, 32):
        masks[f"long_sub_{n}"] = x.long_sub.ge(n)
    masks.update(deep_sub=x.depth.ge(3), disguised_domain=x.disguised_domain,
                 long_path_segment=x.path_segment.ge(40), deep_path=x.path_depth.ge(4),
                 embedded=x.embedded, encoded_path=x.encoded, long_url=x.url_length.gt(80))
    return masks


def screen(x, name, hit, cutoff=30, weight=30):
    # One structural signal per URL. R09 and proposed lexical criteria overlap.
    scores = (x.score + weight * (hit & ~x.r09)).clip(upper=100)
    flags = scores.ge(cutoff)
    new = flags & ~x.score.ge(cutoff)
    phishing = x.label.eq(0)
    tp, fp = int((flags & phishing).sum()), int((flags & ~phishing).sum())
    gained = new & phishing
    return dict(candidate=name, weight=weight, threshold=cutoff, tp=tp, fp=fp,
                recall=tp/phishing.sum(), fpr=fp/(~phishing).sum(),
                hits_phishing=int((hit & phishing).sum()), hits_legitimate=int((hit & ~phishing).sum()),
                added_tp=int(gained.sum()), added_fp=int((new & ~phishing).sum()),
                added_groups=x.loc[gained, "group_id"].nunique(),
                added_common=int((gained & x.common).sum()),
                added_common_groups=x.loc[gained & x.common, "group_id"].nunique(),
                recovered_zero=int((gained & x.score.eq(0)).sum()),
                macro_recall=flags[phishing].groupby(x.group_id[phishing]).mean().mean())


def extract():
    rows = development_rows(DATASET, "explore")
    records = []
    for row in rows.itertuples():
        if pd.notna(row.validation_error):
            continue
        result = analyze_url(row.URL)
        ids = [r["rule_id"] for r in result["triggered_rules"]]
        records.append(dict(source_record=row.source_record, label=row.label, group_id=row.group_id,
                            score=result["risk_score"], r09="R09" in ids, rules=",".join(ids) or "none",
                            **measurements(parse_url(row.URL))))
    return pd.DataFrame(records)


def review(x, folder):
    masks = candidate_masks(x)
    base = masks["alternations_3"] | masks["numeric_6"]
    proposed = base | masks["consonant_run_7"]
    shorter_with_digit = masks["consonant_run_6"] & x.digits.gt(0)
    variants = {
        "transitions_and_numeric_union": base,
        "run6_or_transitions": masks["consonant_run_6"] | masks["alternations_3"],
        "base_or_run6": base | masks["consonant_run_6"],
        "base_or_run6_or_entropy4": base | masks["consonant_run_6"] | masks["entropy_4.0"],
        "base_or_run6_with_digit": base | shorter_with_digit,
        "base_or_run8_or_run6_with_digit": base | masks["consonant_run_8"] | shorter_with_digit,
        "base_or_run7_or_run6_with_digit": proposed | shorter_with_digit,
        "proposed_without_numeric": masks["alternations_3"] | masks["consonant_run_7"],
        "proposed_without_transitions": masks["numeric_6"] | masks["consonant_run_7"],
        "proposed": proposed,
    }
    pd.DataFrame([screen(x, name, mask) for name, mask in variants.items()]).to_csv(
        folder / "combined_candidates.csv", index=False)
    rows = []
    for weight in (0, 15, 20, 25, 30):
        for cutoff in (20, 25, 30, 35, 40, 45, 50, 55, 60):
            score = (x.score + weight * (proposed & ~x.r09)).clip(upper=100)
            for scope, included in (("all", x.label.isin([0, 1])), ("https_root_no_query", x.common)):
                positive = x.label[included].eq(0)
                flagged = score[included].ge(cutoff)
                tp, fp = int((flagged & positive).sum()), int((flagged & ~positive).sum())
                rows.append(dict(weight=weight, cutoff=cutoff, scope=scope, tp=tp, fp=fp,
                                 tn=int((~positive).sum())-fp, fn=int(positive.sum())-tp))
    pd.DataFrame(rows).to_csv(folder / "operating_points.csv", index=False)

    folds = x.group_id.str[:8].map(lambda g: int(g, 16) % 5)
    stability = [dict(fold=i, **screen(part, "proposed", proposed.loc[part.index]))
                 for i, part in x.groupby(folds)]
    pd.DataFrame(stability).to_csv(folder / "discovery_folds.csv", index=False)
    # Examine repetition across nominally independent groups using only the newly matched discovery IDs.
    extra = x.loc[x.label.eq(0) & x.score.lt(30) & ~proposed & shorter_with_digit]
    source = pd.read_csv(DATASET, usecols=["URL"], dtype=str, keep_default_na=False, skip_blank_lines=False)
    runs = Counter(max(CONSONANTS.findall(parse_url(source.URL.iloc[i-1]).domain_label), key=len)
                   for i in extra.source_record)
    audit = dict(dataset_sha256=fingerprint(DATASET), discovery_rows=len(x), groups=x.group_id.nunique(),
                 scored_by_label=x.label.value_counts().to_dict(), common_by_label=x[x.common].label.value_counts().to_dict(),
                 phase4b_zero_phishing=int((x.label.eq(0) & x.score.eq(0)).sum()),
                 phase4b_http_only_phishing=int((x.label.eq(0) & x.rules.eq("R01")).sum()),
                 six_with_digit_extra=len(extra), most_frequent_extra_consonant_sequence=(
                     runs.most_common(1)[0][1] if runs else 0),
                 measurements_sha256=fingerprint(folder / "discovery_measurements.parquet"))
    (folder / "discovery_audit.json").write_text(json.dumps(audit, indent=2), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--review-saved", action="store_true", help="Reuse the completed exploration measurements")
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args()
    folder = args.output
    folder.mkdir(parents=True, exist_ok=True)
    cache = folder / "discovery_measurements.parquet"
    if args.review_saved:
        x = pd.read_parquet(cache)
        review(x, folder)
        return
    if cache.exists():
        parser.error("Measurements already exist. Use --review-saved or a fresh --output directory.")
    x = extract()
    x.to_parquet(cache, index=False)
    masks = candidate_masks(x)
    results = [screen(x, "phase4b", x.r09 & False)]
    results.extend(screen(x, name, hit) for name, hit in masks.items())
    table = pd.DataFrame(results)
    table.to_csv(folder / "single_candidates.csv", index=False)
    review(x, folder)
    print(table[["candidate", "hits_phishing", "hits_legitimate", "added_tp", "added_fp",
                 "added_groups", "added_common", "fpr"]].round(4).to_string(index=False))


if __name__ == "__main__":
    main()
