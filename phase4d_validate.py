"""Paired validation on the original domain-grouped development partition."""

import argparse
from dataclasses import asdict
import json
from math import sqrt
from pathlib import Path
from tempfile import TemporaryDirectory

import pandas as pd

from config import RULE_WEIGHTS
from detector import analyze_url as phase4b_engine, analyze_url_baseline
from detector_phase4d import analyze_url, SETTINGS
from evaluate import DATASET, fingerprint, metrics
from phase4b import development_rows, inner_partition, PHIUSIIL_HASH
from phase4c import check_freeze
from phase4d_explore import OUTPUT


PROFILES = {"baseline": analyze_url_baseline, "phase4b": phase4b_engine, "phase4d": analyze_url}


def score(rows):
    records = []
    for r in rows.itertuples():
        for profile, engine in PROFILES.items():
            result = engine(r.URL)
            rules = result["triggered_rules"]
            records.append(dict(profile=profile, source_record=r.source_record, group_id=r.group_id,
                                label=r.label, valid=result["error"] is None, error=result["error"],
                                risk_score=result["risk_score"], risk_level=result["risk_level"],
                                rule_ids=",".join(rule["rule_id"] for rule in rules) or "none",
                                common=result["scheme"] == "https" and result["path"] in ("", "/")
                                and not result["query"]))
    return pd.DataFrame(records)


def metric_table(frame):
    return [dict(profile=profile, **metrics(group, cutoff)) for profile, group in frame.groupby("profile")
            for cutoff in (30, 60)]


def paired_gain(records, label):
    valid = records.loc[records.valid & records.label.eq(label)]
    pair = valid.pivot(index=["source_record", "group_id"], columns="profile", values="risk_score")
    if pair[["phase4b", "phase4d"]].isna().any().any():
        raise ValueError("Profiles have different validation coverage")
    change = pair.phase4d.ge(30).astype(int) - pair.phase4b.ge(30).astype(int)
    groups = change.groupby(level="group_id").agg(["sum", "size"])
    delta = change.mean()
    residual = groups["sum"] - delta * groups["size"]
    se = sqrt(len(groups) / (len(groups) - 1) * (residual**2).sum()) / len(change) if len(groups)>1 else None
    return dict(groups=len(groups), added=int(change.gt(0).sum()), lost=int(change.lt(0).sum()),
                delta=float(delta), lower=delta-1.96*se if se is not None else None,
                upper=delta+1.96*se if se is not None else None)


def verify_archive(frame, path):
    archived = pd.read_csv(path, keep_default_na=False)
    archived["profile"] = archived.profile.replace({"improved": "phase4b"})
    keys = ["source_record", "profile"]
    fields = ["group_id", "label", "valid", "risk_score", "risk_level", "rule_ids"]
    historical = frame.loc[frame.profile.ne("phase4d")]
    pd.testing.assert_frame_equal(archived.set_index(keys)[fields].sort_index(),
                                  historical.set_index(keys)[fields].sort_index(), check_dtype=False)


def discovery_comparison(x):
    original = x.rules.map({ids: min(100, sum(RULE_WEIGHTS[r] for r in ids.split(",")
                                               if r not in {"R09", "none"})) for ids in x.rules.unique()})
    hit = ((x.pure_numeric & x.length.ge(SETTINGS.numeric_length)) |
           x.transitions.ge(SETTINGS.letter_digit_transitions) | x.consonants.ge(SETTINGS.consonant_run))
    scores = {"baseline": original, "phase4b": x.score,
              "phase4d": (x.score + SETTINGS.weight * (hit & ~x.r09)).clip(upper=100)}
    return [dict(profile=name, **metrics(x[["label"]].assign(valid=True, risk_score=s), cutoff))
            for name, s in scores.items() for cutoff in (30, 60)]


def validate(discovery, out, archive):
    check_freeze()
    if out.exists():
        raise FileExistsError(f"Validation results already exist at {out}. Choose a fresh --output for replay.")
    cache = discovery / "discovery_measurements.parquet"
    audit = json.loads((discovery / "discovery_audit.json").read_text(encoding="utf-8"))
    if audit["dataset_sha256"] != PHIUSIIL_HASH or audit["measurements_sha256"] != fingerprint(cache):
        raise ValueError("Discovery provenance differs from the recorded run")
    x = pd.read_parquet(cache)
    rows = development_rows(DATASET, "validation")
    if (not rows.partition.eq("development").all() or not rows.inner.eq("validation").all()
            or not x.group_id.drop_duplicates().map(inner_partition).eq("explore").all()
            or set(rows.group_id).intersection(x.group_id) or set(rows.source_record).intersection(x.source_record)):
        raise ValueError("Exploration and validation are not disjoint development partitions")
    frame = score(rows)
    verify_archive(frame, archive)
    totals = metric_table(frame)
    summary = dict(dataset_sha256=PHIUSIIL_HASH, settings=asdict(SETTINGS), thresholds=[30, 60],
                   validation_rows=len(rows), validation_groups=rows.group_id.nunique(),
                   validation_group_overlap=0, profile_records_verified_against_archive=2*len(rows),
                   historical_predictions_sha256=fingerprint(archive),
                   code_sha256={p: fingerprint(Path(__file__).with_name(p)) for p in
                                ("detector_phase4d.py", "phase4d_explore.py", "phase4d_validate.py",
                                 "detector.py", "config.py", "phase4b.py", "url_features.py")},
                   discovery_metrics=discovery_comparison(x), validation_metrics=totals,
                   common_support_metrics=metric_table(frame.loc[frame.common]),
                   paired_change_30={name: paired_gain(frame, label) for label, name in ((0, "recall"), (1, "fpr"))})
    out.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=out.parent) as temp:
        work = Path(temp) / "validation"
        work.mkdir()
        frame.to_csv(work / "paired_records.csv", index=False)
        frame.groupby(["profile", "label", "risk_level", "risk_score"], dropna=False).size().rename(
            "urls").to_csv(work / "scores.csv")
        valid = frame.loc[frame.valid]
        missed = valid.label.eq(0) & valid.risk_score.lt(30)
        alarm = valid.label.eq(1) & valid.risk_score.ge(30)
        errors = valid.loc[missed | alarm]
        errors.groupby(["profile", "label", "rule_ids"]).agg(urls=("source_record", "size"),
                      groups=("group_id", "nunique")).to_csv(work / "errors.csv")
        (work / "comparison.json").write_text(json.dumps(summary, indent=2, allow_nan=False), encoding="utf-8")
        work.rename(out)
    print(pd.DataFrame(totals)[["profile", "threshold", "tp", "fp", "tn", "fn", "recall", "fpr"]].to_string(index=False))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--discovery", type=Path, default=OUTPUT)
    parser.add_argument("--output", type=Path, default=OUTPUT / "validation")
    parser.add_argument("--archive", type=Path, default=Path("results/evaluation/phase4b/validation/paired_records.csv"))
    args = parser.parse_args()
    validate(args.discovery, args.output, args.archive)
