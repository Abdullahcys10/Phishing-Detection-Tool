"""Evaluate frozen detectors offline on provenance-checked, independent publisher snapshots."""

import argparse
from hashlib import sha256
from importlib.metadata import version
from importlib.resources import files
import json
from pathlib import Path
import platform
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

import pandas as pd

from dataset_utils import assign_partitions, load_dataset
from evaluate import DATASET, fingerprint
import phase4b
from phase4c_report import write_report
from phase4c_sources import medlineplus_rows, phishtank_rows, snapshot
from url_features import parse_url, URLValidationError


ROOT = Path(__file__).resolve().parent
# Replay source hashes for the consolidated engine. Existing manifests retain the original hashes.
FROZEN = {
    "detector.py": "5cef583ffb17f83b55a1d1d03332532f336eb736b84ff07954de5b9fe865527d",
    "config.py": "e3cb82fb30e584af218679c904f3fe007bbc160904cd482de533fca207436c8a",
    "url_features.py": "104475746683fa968b4f74203957ab0912c44d4ee4ddd5122e2cb5cba4e9bc14",
    "phase4b.py": "58e8a36811654bc09b4c6630247b9e321e23e4154123201f10f61152f74c0eca",
    "dataset_utils.py": "9c2e8060ee69e823a4f6155a9ec54df9a51671d79088636588203f81895a5885",
    "evaluate.py": "f760f0b395a1b387cee6aecbc5d326d7ae35043f33e58c0a196d40cc2ad798a5",
}
PSL_HASH = "b69315c085d53972724b8f2df111ffc329b0c84fe0a47d62c8c91655cc774a38"
TARGET = 1000


def check_freeze():
    for name, expected in FROZEN.items():
        if fingerprint(ROOT / name) != expected:
            raise ValueError(f"Frozen implementation differs: {name}")
    psl = files("tldextract").joinpath(".tld_set_snapshot").read_bytes()
    if (sha256(psl).hexdigest() != PSL_HASH or version("tldextract") != "5.4.0"
            or version("idna") != "3.20"):
        raise ValueError("Frozen hostname grouping dependencies differ")


def url_identity(url):
    """Conservative resource identity for conflict screening. Score the original string."""
    try:
        f = parse_url(url)
        parts = urlsplit(f.url)
        user, sep, _ = parts.netloc.rpartition("@")
        port = parts.port
        if port == (443 if f.scheme == "https" else 80):
            port = None
        return json.dumps((f.scheme, user if sep else None, f.hostname, port,
                           f.path or "/", f.query), ensure_ascii=False)
    except URLValidationError:
        return url.strip(" ")


def recover_group(url):
    # A rejected path/query may still have an unambiguous, screenable authority.
    # Never infer a host from a malformed authority or a string without an explicit scheme.
    try:
        if any(c in url for c in "\r\n\t"):
            return None
        parts = urlsplit(url.strip(" "))
        probe = parts.scheme + "://" + parts.netloc
        parse_url(probe)
        return probe
    except ValueError:
        return None


def reference_groups(reference):
    if fingerprint(reference) != phase4b.PHIUSIIL_HASH:
        raise ValueError("The original PhiUSIIL reference is required")
    base = assign_partitions(load_dataset(reference)[0], 42)
    invalid = base.loc[base.validation_error.notna(), ["URL"]].copy()
    invalid["URL"] = invalid.URL.map(recover_group)
    recovered = assign_partitions(invalid.dropna(), 42)
    return set(base.group_id) | set(recovered.group_id)


def select(rows, known, target=TARGET):
    rows = rows.copy()
    rows["source_record"] = range(1, len(rows) + 1)
    rows.loc[rows.URL.str.strip().eq(""), "reason"] = "missing_url"
    rows["key"] = rows.URL.map(url_identity)
    # A cross-source contradiction quarantines the resource even if one claim failed QA.
    conflicts = rows.groupby("key").label.transform("nunique").gt(1)
    rows.loc[rows.reason.eq("") & conflicts, "reason"] = "conflicting_labels"
    accepted = rows.loc[rows.reason.eq("")].sort_values(["source", "record"])
    dup = accepted.key.duplicated()
    rows.loc[accepted.index[dup], "reason"] = "duplicate"
    candidates = assign_partitions(rows.loc[rows.reason.eq("")], 42)
    invalid = candidates.loc[candidates.validation_error.notna(), ["URL"]].copy()
    invalid["URL"] = invalid.URL.map(recover_group)
    recovered = assign_partitions(invalid.dropna(), 42)
    rows.loc[invalid.index.difference(recovered.index), "reason"] = "unscreenable_group"
    candidates.loc[recovered.index, "group_id"] = recovered.group_id
    rows.loc[candidates.index, "group_id"] = candidates.group_id
    rows.loc[candidates.index, "validation_error"] = candidates.validation_error
    overlapping = candidates.loc[candidates.group_id.isin(known)]
    rows.loc[overlapping.index, "reason"] = "reference_overlap"
    pool = rows.loc[rows.reason.eq("")].copy()
    pool["rank"] = pool.key.map(lambda k: sha256(("CYS502-phase4c-v1\0" + k).encode()).hexdigest())
    pool = pool.sort_values(["rank", "key"])
    pool["within_group"] = pool.groupby(["label", "group_id"]).cumcount()
    chosen = pool.sort_values(["within_group", "rank"]).groupby("label").head(target)
    rows.loc[pool.index, "reason"] = "beyond_target"
    rows.loc[chosen.index, "reason"] = "selected"
    return rows.drop(columns="key"), chosen.drop(columns=["key", "reason", "rank", "within_group"])


def run(folder, reference, destination):
    check_freeze()
    provenance, records = {}, []
    for source, read in (("phishtank", phishtank_rows), ("medlineplus", medlineplus_rows)):
        path, meta = snapshot(folder, source)
        provenance[source] = meta
        records.extend(read(path, meta))
    ledger, selected = select(pd.DataFrame(records), reference_groups(reference))
    counts = ledger.groupby(["source", "reason"]).size().rename("records").reset_index()
    if set(selected.label) != {0, 1}:
        raise ValueError("Both sources need eligible independent records.\n" + counts.to_string(index=False))
    selection = selected[["source_record", "URL", "label", "group_id"]].sort_values("source_record")
    code = {name: fingerprint(ROOT / name) for name in ("phase4c.py", "phase4c_sources.py", "phase4c_report.py")}
    audit = dict(sources=provenance, frozen=FROZEN, public_suffix_list_sha256=PSL_HASH,
                 reference_sha256=phase4b.PHIUSIIL_HASH, target_per_class=TARGET,
                 exclusions_and_selection=counts.to_dict("records"), evaluation_code=code,
                 runtime=dict(python=platform.python_version(),
                              packages={pkg: version(pkg) for pkg in ("idna", "tldextract", "pandas",
                                        "scikit-learn", "matplotlib", "numpy")}))
    run_id = sha256(json.dumps(audit, sort_keys=True).encode()).hexdigest()[:16]
    destination.mkdir(parents=True, exist_ok=True)
    final = destination / run_id
    if final.exists():
        raise FileExistsError(f"This evaluated run already exists: {final}")
    with TemporaryDirectory(dir=destination) as temp:
        out = Path(temp) / "run"
        out.mkdir()
        dataset = out / "selected.csv"
        selection.to_csv(dataset, index=False)
        ledger.drop(columns="URL").to_csv(out / "selection_ledger.csv", index=False)
        phase4b.compare(selected, out, "independent external", dataset, audit)
        write_report(out, selected, ledger)
        out.rename(final)
    return final


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot_folder", type=Path)
    parser.add_argument("--reference", type=Path, default=DATASET)
    parser.add_argument("--output", type=Path, default=Path("results/evaluation/phase4c"))
    args = parser.parse_args()
    print(run(args.snapshot_folder, args.reference, args.output))
