"""Re-evaluate the frozen detector on every eligible labeled dataset in the project.

Reserved URLs (Stage 3 validation and the unscored PhiUSIIL held-out data) are never scored here.
Archived results are compared with fresh ones and never overwritten.
"""

import argparse
import json
from pathlib import Path

import pandas as pd

from compphish_evaluate import PUBLISHED, SOURCE, interval, read_mapping
from dataset_utils import assign_partitions, load_dataset, select_sample
from detector import analyze_url
from evaluate import DATASET, fingerprint, metrics
from phase4c import url_identity
import phase4e
from stage3_data import archived_records


RESULTS = Path("results/evaluation")
RAW = Path("datasets/raw")
KEYS = ["risk_score", "risk_level", "rule_ids"]
PUBLISHED_KIND = "Published evaluation"
DEVELOPMENT = "Development/exploratory"


def read(path, **kwargs):
    return pd.read_csv(path, keep_default_na=False, **kwargs)


def with_scheme(url):
    """The published PhishVN policy: supply https:// only when the scheme is missing."""
    url = url.str.strip(" ")
    return url.where(url.str.match(r"^https?://", case=False), "https://" + url.str.removeprefix("//"))


def phishvn():
    vn = read(RAW / "vn_compphish.csv", dtype=str)
    return vn.assign(URL=with_scheme(vn.url), label=vn.label.map({"phishing": 0, "benign": 1}))


def reserved_urls(phi, published):
    held_out = phi.loc[phi.partition.eq("test") & phi.validation_error.isna(), "URL"]
    held_out = held_out[~held_out.isin(set(published.input_url))]
    return set(read(RESULTS / "stage3/validation.csv", usecols=["URL"]).URL.map(url_identity)), set(held_out.map(url_identity))


def predict(urls):
    results = [analyze_url(url) for url in urls]
    return pd.DataFrame({
        "valid": [r["error"] is None for r in results], "error": [r["error"] or "" for r in results],
        "risk_score": pd.array([r["risk_score"] for r in results], dtype="Int64"),
        "risk_level": [r["risk_level"] or "" for r in results],
        "rule_ids": [",".join(t["rule_id"] for t in r["triggered_rules"]) or "none" for r in results]}, index=urls.index)


def same(fresh, archived):
    """Count rows whose score, risk level or rules differ from the archive."""
    left, right = (frame[KEYS].astype("string").fillna("").reset_index(drop=True) for frame in (fresh, archived))
    return int((left != right).any(axis=1).sum())


def collect(phi, published, reserved):
    """Return the records to score, the archived predictions they must match, and membership checks."""
    ledger_c, ledger_e = archived_records()
    vn = phishvn()
    test = vn.loc[vn.split.eq("test")]
    sample = select_sample(phi.loc[phi.validation_error.isna()], 2000, 42)
    rebuilt = {"PhiUSIIL held-out": sample.loc[sample.partition.eq("test")],
               "Phase 4C": ledger_c.loc[ledger_c.reason.eq("selected")],
               "Phase 4E": ledger_e.loc[ledger_e.cohort.eq("primary")],
               "PhishVN 2026 core": test.loc[test.tier.isin(["gold", "silver"])]}
    membership = {}
    for name, rows in rebuilt.items():
        old = published.loc[published.cohort.eq(name)]
        membership[name] = dict(records=len(old), rebuilt_from_raw=len(rows), identical=(
            sorted(zip(rows.URL, rows.label)) == sorted(zip(old.input_url, old.label))))
    frames = [published.assign(dataset=published.cohort, kind=PUBLISHED_KIND, URL=published.input_url)]
    challenge = ledger_e.loc[ledger_e.cohort.eq("challenge")]
    frames.append(challenge.assign(dataset="Phase 4E challenge", kind="Other: legitimate only, difficult names"))
    frames.append(test.loc[test.tier.eq("bronze")].assign(dataset="PhishVN test, bronze tier", kind="Other: low-confidence labels"))
    stage3 = read(RESULTS / "stage3/development.csv")
    frames.append(stage3.assign(dataset="Stage 3 development: " + stage3.source, kind=DEVELOPMENT))
    round2 = read(RESULTS / "stage3-round2/new_legitimate.csv")
    frames.append(round2.assign(dataset="Stage 3 Round 2: " + round2.source, kind=DEVELOPMENT))
    rows = pd.concat([f[["dataset", "kind", "URL", "label"]] for f in frames], ignore_index=True)
    hit = rows.URL.map(url_identity).isin(reserved) & rows.kind.ne(PUBLISHED_KIND)
    return rows, hit, membership


def summarize(rows):
    table = []
    for (name, kind), part in rows.groupby(["dataset", "kind"], sort=False):
        part = part.loc[part.valid]
        for threshold in (30, 60):
            m = metrics(part, threshold)
            row = dict(dataset=name, kind=kind, threshold=threshold, phishing=m["tp"] + m["fn"], legitimate=m["fp"] + m["tn"],
                       **{k: m[k] for k in ("tp", "tn", "fp", "fn", "accuracy", "precision", "recall", "f1", "fpr")})
            for key, label in (("recall", 0), ("fpr", 1)):
                group = part.loc[part.label.eq(label)]
                flagged = group.risk_score.ge(threshold).astype(int)
                row[key + "_interval"] = (interval(group, flagged, False) or interval(group, flagged, True)) if len(group) else None
            phishing = part.loc[part.label.eq(0)]
            caught = phishing.loc[phishing.risk_score.ge(threshold)]
            row.update(phishing_score_zero=int(phishing.risk_score.eq(0).sum()),
                       caught_by_R09_or_R10=int(caught.rule_ids.str.contains("R09|R10").sum()))
            table.append(row)
    return pd.DataFrame(table)


def shared(rows):
    """Records in each dataset that share a URL or a registrable domain with another."""
    parts = {name: part for name, part in rows.groupby("dataset", sort=False)}
    out = []
    for a, left in parts.items():
        for b, right in parts.items():
            if a != b:
                urls = int(left.identity.isin(set(right.identity)).sum())
                domains = int(left.group_id.isin(set(right.group_id)).sum())
                if domains:
                    out.append(dict(dataset=a, other=b, same_url=urls, same_domain=domains, records=len(left)))
    return pd.DataFrame(out)


def run(out):
    if out.exists():
        raise SystemExit(f"Results already exist at {out}. Choose a fresh --output directory.")
    phase4e.freeze()
    published = read(PUBLISHED)
    phi = assign_partitions(load_dataset(DATASET)[0], 42)
    validation, held_out = reserved_urls(phi, published)
    rows, hit, membership = collect(phi, published, validation | held_out)
    reserved_skipped = rows.loc[hit].groupby("dataset").size().to_dict()
    rows = rows.loc[~hit].copy()
    rows = pd.concat([rows, predict(rows.URL)], axis=1)
    reproduction = dict(membership=membership, published_mismatches=same(rows.iloc[:len(published)], published))

    # CompPhish: score again, except reserved URLs, which keep their archived predictions.
    archived = read(RESULTS / "compphish-2026/predictions.csv")
    source = read_mapping(SOURCE)
    archived["risk_score"] = pd.to_numeric(archived.risk_score).astype("Int64")
    identity = archived.URL.map(url_identity)
    in_validation, in_held_out = identity.isin(validation), identity.isin(held_out)
    again = ~(in_validation | in_held_out)
    reproduction["compphish"] = dict(
        source_rows_identical=source.URL.tolist() == archived.URL.tolist()
        and source.original_label.tolist() == archived.original_label.astype(str).tolist(),
        scored_again=int(again.sum()), mismatches=same(predict(archived.URL[again]), archived[again]),
        stage3_validation_urls_not_scored_again=int(in_validation.sum()),
        phiusiil_held_out_urls_not_scored_again=int(in_held_out.sum()))
    for column, name in (("complete_eligible", "CompPhish, complete"), ("strict_domain-disjoint", "CompPhish, strict")):
        part = archived.loc[archived[column].astype(str).eq("True")]
        rows = pd.concat([rows, part.assign(dataset=name, kind="Partially overlapping external benchmark")[rows.columns]])
    rows["identity"] = rows.URL.map(url_identity)
    rows["group_id"] = assign_partitions(rows[["URL"]], 42).group_id
    rows = rows.reset_index(drop=True)
    table = summarize(rows)
    old = read(PUBLISHED.with_name("comparison.csv")).set_index(["cohort", "threshold"])
    new = table.set_index(["dataset", "threshold"])
    reproduction["published_confusion_matrices_identical"] = bool(
        (new.loc[old.index, ["tp", "tn", "fp", "fn"]].to_numpy() == old[["tp", "tn", "fp", "fn"]].to_numpy()).all())
    reproduction["reserved_urls_skipped"] = reserved_skipped
    files = [p for p in sorted(RAW.rglob("*")) if p.is_file()]
    out.mkdir(parents=True)
    rows.drop(columns="identity").to_csv(out / "predictions.csv", index=False)
    table.to_csv(out / "metrics.csv", index=False)
    shared(rows).to_csv(out / "overlap.csv", index=False)
    (out / "reproduction.json").write_text(json.dumps(reproduction, indent=2), encoding="utf-8")
    (out / "hashes.json").write_text(json.dumps(
        {p.as_posix(): fingerprint(p) for p in [*files, *map(Path, ("detector.py", "config.py", "url_features.py", "evaluate_all.py",
                                                                    "compphish_evaluate.py"))]}, indent=2), encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=RESULTS / "comprehensive-2026-12-04")
    run(parser.parse_args().output)
