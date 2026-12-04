"""Evaluate the frozen detector once on CompPhish 2026. See COMPPHISH_PROTOCOL.md."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
from xml.etree import ElementTree
import zipfile

import numpy as np
import pandas as pd
from scipy.stats import beta

from dataset_utils import assign_partitions, load_dataset
from detector import analyze_url
from evaluate import DATASET, fingerprint, metrics
from phase4c import url_identity
from phase4c_sources import medlineplus_rows, phishtank_rows, snapshot
import phase4e
from phase4e_sources import read_rows
from stage3_legit import categories


SOURCE = Path("datasets/raw/Mapping_File.xlsx")
SOURCE_HASH = "e6dda6a21d925f8aba36090f295b08e9808a5dfe8dd3276bf8cd82022855f14a"
PUBLISHED = Path("results/evaluation/phase4h/predictions.csv")
THRESHOLDS = (30, 60)
SEED = 20261204
TAGS = ("cloud_hosted", "complex_subdomain", "deep_link", "query", "international")
NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
CODE = ("COMPPHISH_PROTOCOL.md", "compphish_evaluate.py", "detector.py", "config.py", "url_features.py")


def read_mapping(path):
    """Read the single worksheet without an Excel library."""
    with zipfile.ZipFile(path) as book:
        strings = ["".join(t.text or "" for t in item.iter(NS + "t"))
                   for item in ElementTree.fromstring(book.read("xl/sharedStrings.xml")).iter(NS + "si")]
        rows = []
        for row in ElementTree.fromstring(book.read("xl/worksheets/sheet1.xml")).iter(NS + "row"):
            cells = {re.match("[A-Z]+", c.get("r")).group(): c for c in row.iter(NS + "c")}
            values = [cells[name].find(NS + "v").text for name in "ABC"]
            rows.append([strings[int(v)] if cells[name].get("t") == "s" else v for name, v in zip("ABC", values)])
    if rows[0] != ["serial_number", "url", "label"]:
        raise ValueError("Unexpected columns")
    return pd.DataFrame(rows[1:], columns=["serial_number", "URL", "original_label"])


def earlier_data():
    """URLs from every dataset the project has used. They are read only to find overlap."""
    published = pd.read_csv(PUBLISHED, keep_default_na=False)
    data = {name: rows.input_url for name, rows in published.groupby("cohort")}
    for name, path in (("Stage 3 development", "stage3/development.csv"), ("Stage 3 validation", "stage3/validation.csv"),
                       ("Stage 3 Round 2", "stage3-round2/new_legitimate.csv")):
        data[name] = pd.read_csv(Path("results/evaluation") / path, usecols=["URL"], keep_default_na=False).URL
    data["PhiUSIIL archive"] = load_dataset(DATASET)[0].URL
    for source, read in (("phishtank", phishtank_rows), ("medlineplus", medlineplus_rows)):
        data[f"Phase 4C {source} archive"] = [r["URL"] for r in read(*snapshot(phase4e.PRIOR, source))]
    folder = Path("datasets/raw/phase4e/20261119T110116Z")
    for source in ("phishtank", "openphish", "jdm", "twofa", "firefox"):
        path, meta = phase4e.metadata(folder, source)
        data[f"Phase 4E {source} archive"] = [r["URL"] for r in read_rows(source, path, meta, phase4e.AFTER_4C)]
    vn = pd.read_csv("datasets/raw/vn_compphish.csv", usecols=["url"], dtype=str, keep_default_na=False).url.str.strip(" ")
    data["PhishVN archive"] = vn.where(vn.str.match(r"^https?://", case=False), "https://" + vn.str.removeprefix("//"))
    return data


def prepare(rows, earlier):
    """Give every record a status, and mark domains already used by the project."""
    rows = assign_partitions(rows, 42).drop(columns="partition")
    rows["label"] = rows.original_label.map({"0": 1, "1": 0})  # CompPhish: 1 is phishing. This project: 0 is phishing.
    rows["identity"] = rows.URL.map(url_identity)
    valid = rows.validation_error.isna()
    rows["status"] = np.where(~valid, "rejected", np.where(rows.duplicated("identity"), "repeated", "eligible"))
    rows["overlap"] = ""
    table = []
    for name, urls in earlier.items():
        old = assign_partitions(pd.DataFrame({"URL": sorted({u for u in urls if u})}), 42)
        old = old.loc[old.validation_error.isna()]
        hits = {"exact URL": rows.URL.isin(set(old.URL)), "normalized URL": rows.identity.isin(set(old.URL.map(url_identity))),
                "domain": rows.group_id.isin(set(old.group_id))}
        rows.loc[valid & hits["domain"], "overlap"] += name + "; "
        for kind, hit in hits.items():
            for label, title in ((0, "phishing"), (1, "legitimate")):
                table.append(dict(data=name, match=kind, label=title, records=int((valid & hit & rows.label.eq(label)).sum())))
    return rows.drop(columns="identity"), pd.DataFrame(table)


def analysis_sets(rows):
    eligible = rows.loc[rows.status.eq("eligible")]
    strict = eligible.loc[eligible.overlap.eq("")]
    order = strict.URL.map(lambda url: sha256(f"compphish-2026\0{url}".encode()).hexdigest())
    single = strict.loc[order.sort_values().index].drop_duplicates(["group_id", "label"]).sort_index()
    return {"complete eligible": eligible, "strict domain-disjoint": strict, "strict, one per domain": single}


def interval(rows, flagged, exact):
    k, n = int(flagged.sum()), len(flagged)
    if exact:
        return [float(beta.ppf(0.025, k, n - k + 1)) if k else 0.0, float(beta.ppf(0.975, k + 1, n - k)) if k < n else 1.0]
    if k in (0, n):
        return None  # A bootstrap cannot estimate uncertainty when every result is the same.
    groups = flagged.groupby(rows.group_id).agg(["sum", "size"]).to_numpy()
    weights = np.random.default_rng(SEED).multinomial(len(groups), np.full(len(groups), 1 / len(groups)), size=2000)
    totals = weights @ groups
    return np.quantile(totals[:, 0] / totals[:, 1], [0.025, 0.975]).tolist()


def rule_summary(rows):
    out = {}
    for label, name in ((0, "phishing"), (1, "legitimate")):
        part = rows.loc[rows.label.eq(label)]
        flagged = part.loc[part.risk_score.ge(30)]
        dominant = flagged.rule_ids.str.contains("R09|R10")
        tags = part.URL.map(categories)
        out[name] = dict(
            urls=len(part), score_zero=int(part.risk_score.eq(0).sum()), scores={str(k): int(v) for k, v in part.risk_score.value_counts().sort_index().items()},
            rules={f"R{i:02d}": int(part.rule_ids.str.contains(f"R{i:02d}").sum()) for i in range(1, 11)},
            flagged_30=len(flagged), flagged_with_R09_or_R10=int(dominant.sum()),
            flagged_combinations=flagged.rule_ids.value_counts().head(10).to_dict(),
            patterns={tag: dict(urls=int((has := tags.map(lambda t: tag in t)).sum()), flagged=int(part.risk_score.ge(30)[has].sum()))
                      for tag in TAGS})
    return out


def run(out):
    if out.exists():
        raise SystemExit(f"Results already exist at {out}. The protocol allows one run.")
    phase4e.freeze()
    if fingerprint(SOURCE) != SOURCE_HASH:
        raise SystemExit("The CompPhish file differs from the one in the protocol.")
    rows, overlap = prepare(read_mapping(SOURCE), earlier_data())
    results = [analyze_url(url) for url in rows.URL]
    rows["valid"] = [r["error"] is None for r in results]
    rows["error"] = [r["error"] or "" for r in results]
    rows["risk_score"] = pd.array([r["risk_score"] for r in results], dtype="Int64")
    rows["risk_level"] = [r["risk_level"] or "" for r in results]
    rows["rule_ids"] = [",".join(t["rule_id"] for t in r["triggered_rules"]) or "none" for r in results]
    rows = rows.drop(columns="validation_error")
    sets = analysis_sets(rows)
    summary = {}
    for name, part in sets.items():
        summary[name] = dict(rules=rule_summary(part), domains=part.groupby("label").group_id.nunique().to_dict())
        for threshold in THRESHOLDS:
            m = metrics(part, threshold)
            for key, label in (("recall", 0), ("fpr", 1)):
                group = part.loc[part.label.eq(label)]
                m[key + "_interval"] = interval(group, group.risk_score.ge(threshold).astype(int), "one per domain" in name)
            summary[name][f"threshold_{threshold}"] = m
        rows[name.replace(",", "").replace(" ", "_")] = rows.index.isin(part.index)
    rejected = int((rows.status.eq("rejected") & rows.label.eq(0)).sum())
    m = summary["complete eligible"]["threshold_30"]
    configuration = dict(source=str(SOURCE), source_sha256=SOURCE_HASH, thresholds=THRESHOLDS, seed=SEED,
                         hashes={name: fingerprint(Path(name)) for name in CODE})
    counts = rows.groupby(["status", "label"]).size().rename("records").reset_index()
    out.mkdir(parents=True)
    rows.to_csv(out / "predictions.csv", index=False)
    overlap.to_csv(out / "overlap.csv", index=False)
    counts.to_csv(out / "exclusions.csv", index=False)
    (out / "configuration.json").write_text(json.dumps(configuration, indent=2), encoding="utf-8")
    (out / "metrics.json").write_text(json.dumps(
        dict(recall_with_rejected_as_missed=m["tp"] / (m["tp"] + m["fn"] + rejected), results=summary), indent=2), encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("results/evaluation/compphish-2026"))
    run(parser.parse_args().output)
