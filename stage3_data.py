"""Build leakage-controlled Stage 3 development and validation partitions. See STAGE3_PROTOCOL.md."""

from hashlib import sha256
from pathlib import Path
import re

import pandas as pd

from dataset_utils import assign_partitions, load_dataset
from evaluate import DATASET
import phase4c
from phase4c_sources import medlineplus_rows, phishtank_rows, snapshot
import phase4e
from url_features import parse_url


RAW = Path("datasets/raw")
PUBLISHED = Path("results/evaluation/phase4h/predictions.csv")
SEED = "stage3-2026"
CAP = 3000  # Largest number of domains per source, class and partition.
# A domain found in several sources is kept only in the first listed, so scarce sources keep their domains.
SOURCES = ["services", "medlineplus", "phishvn", "phishtank", "phiusiil"]


def rank(value):
    return sha256(f"{SEED}\0{value}".encode()).hexdigest()


def archived_records():
    """Rebuild the 4C and 4E selection ledgers from raw snapshots, with the URLs they omit."""
    records = []
    for source, read in (("phishtank", phishtank_rows), ("medlineplus", medlineplus_rows)):
        path, meta = snapshot(phase4e.PRIOR, source)
        records.extend(read(path, meta))
    known = phase4c.reference_groups(DATASET)
    ledger_c, _ = phase4c.select(pd.DataFrame(records), known)
    ledger_e, _ = phase4e.prepare([RAW / "phase4e/20261119T110116Z"], DATASET, phase4e.PRIOR)
    return ledger_c, ledger_e


def collect():
    """Return approved development records plus the URLs of evaluated cohorts, which are only excluded."""
    phi = assign_partitions(load_dataset(DATASET)[0], 42)
    held_out = phi.loc[phi.partition.eq("test")]
    frames = [phi.loc[phi.partition.eq("development"), ["URL", "label"]].assign(source="phiusiil")]
    c, e = archived_records()
    frames.append(c.loc[c.reason.isin(["beyond_target", "reference_overlap"]), ["URL", "label", "source"]])
    unused = e.cohort.eq("excluded") & e.source.isin(["jdm", "twofa", "firefox"]) & e.reason.isin(
        ["beyond_target", "phiusiil_overlap", "phase4c_overlap", "both_prior_corpora"])
    frames.append(e.loc[unused, ["URL", "label"]].assign(source="services"))
    vn = pd.read_csv(RAW / "vn_compphish.csv", dtype=str, keep_default_na=False)
    # As in the published cohort, leave out the low-confidence bronze tier.
    vn = vn.loc[vn.split.isin(["train", "val"]) & vn.tier.isin(["gold", "silver"]) & vn.url.str.strip().ne("")]
    # The published PhishVN policy: supply https:// only when the scheme is missing.
    url = vn.url.str.strip(" ")
    url = url.where(url.str.match(r"^https?://", case=False), "https://" + url.str.removeprefix("//"))
    frames.append(pd.DataFrame({"URL": url, "label": vn.label.map({"phishing": 0, "benign": 1}), "source": "phishvn"}))
    pool = pd.concat(frames, ignore_index=True)
    evaluated = pd.concat([pd.read_csv(PUBLISHED, usecols=["input_url"], keep_default_na=False).input_url,
                           e.loc[e.cohort.isin(["primary", "challenge"]), "URL"]])
    return pool, evaluated, set(held_out.group_id)


def template_keys(url):
    """Campaign fingerprints: numbered domain-name templates and long shared paths."""
    f = parse_url(url)
    keys = []
    label = re.sub(r"\d+", "0", f.domain_label)
    if f.registered_domain and len(label) >= 8 and label != f.domain_label:
        keys.append("label:" + label)
    path = re.sub(r"\d+", "0", f.path.lower()).rstrip("/")
    if len(path) >= 25:
        keys.append("path:" + path)
    return keys


def clusters(rows):
    """Join domains that share a template key, so related URLs stay in one partition."""
    parent = {}

    def find(x):
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for row in rows.itertuples():
        for key in template_keys(row.URL):
            parent[find(key)] = find(row.group_id)
    return rows.group_id.map(find)


def build():
    pool, evaluated, held_out = collect()
    counts = {"collected": pool.groupby(["source", "label"]).size()}
    pool["evaluated"] = False
    rows = pd.concat([pool, pd.DataFrame({"URL": evaluated, "label": -1, "source": "evaluated", "evaluated": True})],
                     ignore_index=True)
    rows = assign_partitions(rows, 42)
    rows = rows.loc[rows.validation_error.isna()].drop(columns=["partition", "validation_error"])
    rows["cluster"] = clusters(rows)
    blocked = rows.group_id.isin(held_out) | rows.evaluated
    rows = rows.loc[~rows.cluster.isin(rows.loc[blocked, "cluster"])].copy()
    counts["after removing evaluated or held-out domains and their campaigns"] = rows.groupby(["source", "label"]).size()
    rows = rows.loc[rows.groupby("URL").label.transform("nunique").eq(1)].drop_duplicates("URL")
    rows["partition"] = rows.cluster.map(
        lambda c: "validation" if int(rank(c)[:8], 16) < 0.4 * 2**32 else "development")
    # Extra false-positive check: real deep links, one per hostname. Hostnames can share a domain.
    links = rows.loc[rows.source.isin(["services", "medlineplus"])].copy()
    links["host"] = links.URL.map(lambda url: parse_url(url).hostname)
    links["rank"] = links.URL.map(rank)
    links = links.sort_values("rank").drop_duplicates("host").assign(source="deep_links")
    # One URL per domain and class.
    rows["order"] = rows.source.map(SOURCES.index)
    rows["rank"] = rows.URL.map(rank)
    rows = rows.sort_values(["order", "rank"]).drop_duplicates(["group_id", "label"])
    counts["one URL per domain"] = rows.groupby(["partition", "source", "label"]).size()
    rows = rows.sort_values("rank").groupby(["partition", "source", "label"]).head(CAP)
    counts["final"] = rows.groupby(["partition", "source", "label"]).size()
    counts["deep-link hostnames"] = links.groupby(["partition", "source", "label"]).size()
    rows = pd.concat([rows, links])[["partition", "source", "label", "group_id", "cluster", "URL"]]
    return rows.sort_values(["partition", "source", "URL"]).reset_index(drop=True), counts
