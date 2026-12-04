"""Quality-check the collected legitimate URLs and add them to Stage 3 development data only."""

import csv
from hashlib import sha256
import json
from pathlib import Path
import re

import pandas as pd
import tldextract

from dataset_utils import assign_partitions, load_dataset
from evaluate import DATASET
import phase4c
from phase4c_sources import phishtank_rows, snapshot
import phase4e
from phase4e_sources import bound_link, read_rows
from stage3_data import PUBLISHED, RAW, clusters, rank
from url_features import parse_url


SNAPSHOT = RAW / "stage3/20261204T054307Z"
ROUND1 = Path("results/evaluation/stage3")
PER_CATEGORY = 800  # Wikidata domains drawn for each category, by fixed hash.
PER_SOURCE_HOSTS = 3000
LOGIN = re.compile(r"log-?in|sign-?in|log-?on|passw|account|auth|sso", re.IGNORECASE)
WITHOUT_PLATFORMS = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, fallback_to_snapshot=True)


def read_snapshot(source, name):
    path = SNAPSHOT / name
    meta = json.loads((SNAPSHOT / f"{name}.meta.json").read_text(encoding="utf-8"))
    if sha256(path.read_bytes()).hexdigest() != meta["sha256"]:
        raise ValueError(f"The {source} snapshot changed")
    return path


def collected():
    rows = []
    with read_snapshot("wikidata", "wikidata.tsv").open(encoding="utf-8", newline="") as stream:
        for item in csv.DictReader(stream, delimiter="\t", quoting=csv.QUOTE_NONE):
            rows.append(("wikidata", item["?url"].strip("<>")))
    with read_snapshot("gsa", "gsa.csv").open(encoding="utf-8-sig", newline="") as stream:
        for item in csv.DictReader(stream):
            rows.append(("gsa", "https://" + item["initial_url"].strip()))
    for domain, url in json.loads(read_snapshot("apple", "apple.json").read_text(encoding="utf-8")).items():
        if bound_link(url, [domain]):
            rows.append(("apple", url))
    return pd.DataFrame(rows, columns=["source", "URL"])


def phishing_groups():
    """Domains named by any local phishing source. They are ambiguous, so they cannot be legitimate examples."""
    phi = load_dataset(DATASET)[0]
    urls = list(phi.loc[phi.label.eq(0), "URL"])
    path, meta = snapshot(phase4e.PRIOR, "phishtank")
    urls += [r["URL"] for r in phishtank_rows(path, meta) if r["URL"]]
    folder = RAW / "phase4e/20261119T110116Z"
    for source in ("phishtank", "openphish"):
        path, meta = phase4e.metadata(folder, source)
        urls += [r["URL"] for r in read_rows(source, path, meta, phase4e.AFTER_4C) if r["URL"]]
    vn = pd.read_csv(RAW / "vn_compphish.csv", usecols=["url", "label"], dtype=str, keep_default_na=False)
    bad = vn.loc[vn.label.eq("phishing"), "url"].str.strip(" ")
    urls += list(bad.where(bad.str.match(r"^https?://", case=False), "https://" + bad.str.removeprefix("//")))
    return set(assign_partitions(pd.DataFrame({"URL": sorted(set(urls))}), 42).group_id)


def categories(url):
    f = parse_url(url)
    sub = [label for label in f.subdomain.split(".") if label and label != "www"]
    tags = {
        "cloud_hosted": bool(f.registered_domain)
        and WITHOUT_PLATFORMS.extract_str(f.hostname).top_domain_under_public_suffix != f.registered_domain,
        "complex_subdomain": len(sub) >= 2,
        "login": bool(LOGIN.search(f.hostname + f.path)),
        "deep_link": len([part for part in f.path.split("/") if part]) >= 2,
        "query": bool(f.query),
        "international": f.is_internationalized,
        "unusual_hostname": any(len(re.findall(r"\d", label)) >= 4 or label.count("-") >= 2 or len(label) >= 16
                                for label in [*sub, f.domain_label] if not label.startswith("xn--")),
    }
    return {name for name, hit in tags.items() if hit}


def build():
    rows = assign_partitions(collected(), 42)
    counts = {"collected": rows.source.value_counts()}
    rows = rows.loc[rows.validation_error.isna()].drop(columns=["partition", "validation_error"])
    counts["valid URL"] = rows.source.value_counts()
    # Validation and evaluated URLs are read only to exclude their domains and campaign templates.
    validation = pd.read_csv(ROUND1 / "validation.csv", usecols=["URL", "group_id"], keep_default_na=False)
    evaluated = pd.read_csv(PUBLISHED, usecols=["input_url"], keep_default_na=False).input_url
    held_out = assign_partitions(load_dataset(DATASET)[0], 42)
    held_out = held_out.loc[held_out.partition.eq("test")]
    vn = pd.read_csv(RAW / "vn_compphish.csv", usecols=["url", "split"], dtype=str, keep_default_na=False)
    test = vn.loc[vn.split.eq("test"), "url"].str.strip(" ")
    test = test.where(test.str.match(r"^https?://", case=False), "https://" + test.str.removeprefix("//"))
    development = pd.read_csv(ROUND1 / "development.csv", usecols=["group_id"])
    block = assign_partitions(pd.DataFrame({"URL": sorted(set(evaluated) | set(test))}), 42)
    blocked = pd.concat([block.loc[block.validation_error.isna(), ["URL", "group_id"]], validation,
                         held_out.loc[held_out.validation_error.isna(), ["URL", "group_id"]]], ignore_index=True)
    joined = pd.concat([rows.assign(new=True), blocked.assign(new=False)], ignore_index=True)
    joined["cluster"] = clusters(joined)
    bad = set(joined.loc[~joined.new, "cluster"])
    rows = joined.loc[joined.new & ~joined.cluster.isin(bad)].drop(columns="new")
    counts["after removing evaluated, held-out and validation domains"] = rows.source.value_counts()
    rows = rows.loc[~rows.group_id.isin(phishing_groups())]
    counts["after removing domains in phishing sources"] = rows.source.value_counts()
    rows = rows.loc[~rows.group_id.isin(set(development.group_id))].drop_duplicates("URL").copy()
    counts["after removing domains already in development data"] = rows.source.value_counts()
    rows["order"] = rows.URL.map(rank)
    rows = rows.sort_values("order")
    rows["tags"] = rows.URL.map(lambda url: " ".join(sorted(categories(url))))
    # Scarce sources keep shared domains.
    rows["priority"] = rows.source.map({"apple": 0, "gsa": 1, "wikidata": 2})
    hosts = rows.loc[rows.source.eq("gsa")].head(PER_SOURCE_HOSTS).assign(source="gsa_hosts")
    domains = rows.sort_values(["priority", "order"]).drop_duplicates("group_id")
    wiki = domains.loc[domains.source.eq("wikidata")]
    names = ("cloud_hosted", "complex_subdomain", "login", "deep_link", "query", "international", "unusual_hostname")
    picked = pd.concat([wiki.loc[wiki.tags.str.split().map(lambda t: name in t)].head(PER_CATEGORY) for name in names])
    out = pd.concat([domains.loc[domains.source.ne("wikidata")], picked.drop_duplicates("group_id"), hosts])
    out = out.assign(label=1, partition="development")[
        ["partition", "source", "label", "group_id", "cluster", "URL", "tags"]].sort_values(["source", "URL"])
    counts["selected"] = out.source.value_counts()
    counts["selected by category"] = out.tags.str.split().explode().value_counts()
    return out.reset_index(drop=True), counts
