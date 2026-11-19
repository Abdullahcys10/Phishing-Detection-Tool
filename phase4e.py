"""Final evaluation on new publisher snapshots, with fixed profiles and prior-group exclusions."""

import argparse
from dataclasses import asdict
from hashlib import sha256
from importlib.metadata import version
import json
from pathlib import Path
import platform
import re
from tempfile import TemporaryDirectory
from urllib.parse import unquote

import pandas as pd

from config import HIGH_RISK_SCORE_THRESHOLD, SUSPICIOUS_SCORE_THRESHOLD
from dataset_utils import assign_partitions
from detector_phase4d import CONSONANTS, TRANSITIONS, SETTINGS
from evaluate import DATASET, fingerprint
import phase4c
from phase4c_sources import medlineplus_rows, phishtank_rows, snapshot, timestamp
from phase4d_validate import score
from phase4e_report import report
from phase4e_sources import metadata, read_rows, SOURCES
from url_features import parse_url, URLValidationError


FROZEN_4D = "2da1c0279f8e9ee1abd8d623b4b19cce708feba5c7cf308721355e8b5c297443"
PRIOR = Path("datasets/raw/phase4c/20261119T064455Z")
PRIOR_HASHES = {"phishtank": "8aad4719b1e657b346d0b5a504e52241d02e2b3dc61ab45ae52bbb3763e8499b",
                "medlineplus": "9cdeea9d3a01d0220e25385f1f605255812387f71d14ff42ce0034d787f174c8"}
# UTC completion time of the verified Phase 4D run, rounded up to the next second.
AFTER_4D = timestamp("2026-11-19T10:53:08Z")
AFTER_4C = timestamp("2026-11-19T06:44:56.731125+00:00")


def freeze():
    phase4c.check_freeze()
    if (fingerprint(Path(__file__).with_name("detector_phase4d.py")) != FROZEN_4D
            or asdict(SETTINGS) != dict(numeric_length=6, letter_digit_transitions=3, consonant_run=7, weight=30)
            or (SUSPICIOUS_SCORE_THRESHOLD, HIGH_RISK_SCORE_THRESHOLD) != (30, 60)):
        raise ValueError("The archived Phase 4D settings or implementation changed")


def earlier_external_groups(folder):
    urls = set()
    for source, reader in (("phishtank", phishtank_rows), ("medlineplus", medlineplus_rows)):
        path, meta = snapshot(folder, source)
        if meta["sha256"] != PRIOR_HASHES[source]:
            raise ValueError("Expected the original Phase 4C source bytes")
        urls.update(r["URL"] for r in reader(path, meta) if r["URL"])
    prior = assign_partitions(pd.DataFrame({"URL": sorted(urls)}), 42)
    invalid = prior.loc[prior.validation_error.notna(), ["URL"]].copy()
    invalid["URL"] = invalid.URL.map(phase4c.recover_group)
    recovered = assign_partitions(invalid.dropna(), 42)
    return set(prior.loc[prior.validation_error.isna(), "group_id"]) | set(recovered.group_id)


def characteristics(row):
    keys = ("protocol", "path_type", "query", "login", "search", "application", "redirect_marker",
            "number_in_url", "domain_digits", "abbreviation", "r10_pattern")
    try:
        f = parse_url(row.URL)
    except URLValidationError:
        return dict.fromkeys(keys, "unparsed")
    path = unquote(f.path).lower()
    tokens = set(re.findall(r"[a-z]+", path + "/" + f.subdomain))
    names = {k.lower() for k, _ in f.query_parameters}
    label = f.domain_label if f.registered_domain and not f.domain_label.startswith("xn--") else ""
    digits = sum(c.isdigit() for c in label)
    name = str(row.publisher_id) if row.label == 1 else ""
    words = re.findall("[A-Za-z]+", name)
    abbr = (len(label) >= 2 and label.isalpha() and
            (any(w.isupper() and w.lower() == label for w in words)
             or (len(words) >= 2 and "".join(w[0].lower() for w in words) == label)))
    digit_class = "numeric only" if label and digits == len(label) else "mixed digits" if digits else "no digits"
    patterns = []
    if label.isdigit() and len(label) >= 6:
        patterns.append("numeric")
    if len(TRANSITIONS.findall(label)) >= 3:
        patterns.append("transitions")
    if any(len(s) >= 7 for s in CONSONANTS.findall(label)):
        patterns.append("consonants")
    login = bool(tokens & {"login", "signin", "logon", "sso", "oauth", "authorize", "authenticate"}
                 or re.search(r"(?:log|sign)[-_ /]in", path))
    search = row.field == "search_endpoint" or bool(tokens & {"search", "recherche", "buscar"}
                                                    or names & {"q", "query", "search", "searchterm"})
    app = bool(tokens & {"app", "apps", "application", "account", "settings", "dashboard", "portal", "profile"})
    redirect = bool(tokens & {"redirect", "redirector", "outbound"}
                    or names & {"redirect", "redirect_uri", "redirect_url", "returnurl", "return_url",
                                "returnto", "next", "continue", "destination"})
    return dict(zip(keys, (f.scheme, "root" if f.path in ("", "/") else "non-root", bool(f.query), login,
                           search, app, redirect, any(c.isdigit() for c in f.url), digit_class,
                           "service-name supported" if abbr else "short letters (2-4)" if label.isalpha()
                           and 2 <= len(label) <= 4 else "other", "+".join(patterns) or "none")))


def prepare(folders, reference, prior, published_after=None):
    records, sources, unavailable = [], [], {}
    for folder in sorted(folders):
        failures = json.loads((folder / "unavailable.json").read_text(encoding="utf-8"))
        unavailable[folder.name] = failures
        for source in SOURCES:
            if source in failures:
                continue
            path, meta = metadata(folder, source)
            if timestamp(meta["retrieved_at"]) <= AFTER_4D or meta["sha256"] in PRIOR_HASHES.values():
                if source == "phishtank" and meta["sha256"] == PRIOR_HASHES[source]:
                    unavailable[folder.name][source] = {"reason": "identical Phase 4C payload"}
                    continue
                raise ValueError("Snapshot predates the freeze or reuses Phase 4C bytes")
            sources.append(meta)
            for r in read_rows(source, path, meta, max(AFTER_4C, published_after or AFTER_4C)):
                if (published_after and source == "openphish" and not r["reason"]
                        and timestamp(meta["published"]) <= published_after):
                    r["reason"] = "feed_published_before_cutoff"
                r["snapshot"] = folder.name
                r["field"] = r.get("field", "verified_feed")
                records.append(r)
    if not records:
        raise ValueError("No publisher records available for evaluation")
    phi, external = phase4c.reference_groups(reference), earlier_external_groups(prior)
    ledger, selected = phase4c.select(pd.DataFrame(records), phi | external)
    overlap = ledger.reason.eq("reference_overlap")
    in_phi, in_external = ledger.group_id.isin(phi), ledger.group_id.isin(external)
    ledger.loc[overlap & in_phi, "reason"] = "phiusiil_overlap"
    ledger.loc[overlap & in_external, "reason"] = "phase4c_overlap"
    ledger.loc[overlap & in_phi & in_external, "reason"] = "both_prior_corpora"
    if set(selected.group_id) & (phi | external):
        raise AssertionError("Historical group leakage")
    if selected.empty:
        raise ValueError("No independent URLs survived screening")
    ledger = ledger.merge(pd.DataFrame([characteristics(row) for row in ledger.itertuples()],
                                       index=ledger.index), left_index=True, right_index=True)
    # A separate legitimate challenge sample includes all remaining unseen groups matching the
    # stated numeric/abbreviation conditions. It never changes the primary sample or prevalence.
    extra = (ledger.reason.eq("beyond_target") & ledger.label.eq(1) & ~ledger.group_id.isin(selected.group_id)
             & (ledger.domain_digits.isin(["numeric only", "mixed digits"])
                | ledger.abbreviation.isin(["short letters (2-4)", "service-name supported"])
                | ~ledger.r10_pattern.isin(["none", "unparsed"])))
    ledger["cohort"] = "excluded"
    ledger.loc[ledger.reason.eq("selected"), "cohort"] = "primary"
    ledger.loc[extra, "cohort"] = "challenge"
    audit = dict(sources=sources, unavailable=unavailable, prior_sha256=PRIOR_HASHES,
                 optional_phishing_publication_cutoff=published_after.isoformat() if published_after else None,
                 phishtank_verification_cutoff=AFTER_4C.isoformat(), archived_4d_run_utc=AFTER_4D.isoformat(),
                 phiusiil_sha256=fingerprint(reference), prior_group_counts=[len(phi), len(external)],
                 matched_historical_groups_in_primary=0, settings=asdict(SETTINGS), thresholds=[30, 60],
                 freeze={**phase4c.FROZEN, "detector_phase4d.py": FROZEN_4D}, psl_sha256=phase4c.PSL_HASH,
                 evaluation_code={p: fingerprint(Path(__file__).with_name(p)) for p in
                    ("phase4e.py", "phase4e_sources.py", "phase4e_report.py", "phase4c.py",
                     "phase4c_sources.py", "phase4d_validate.py")},
                 python=platform.python_version(), packages={p: version(p) for p in
                    ("pandas", "numpy", "matplotlib", "tldextract", "idna", "scikit-learn")})
    return ledger, audit


def run(folders, destination, reference=DATASET, prior=PRIOR, published_after=None):
    freeze()
    ledger, audit = prepare(folders, reference, prior, published_after)
    run_id = sha256(json.dumps(audit, sort_keys=True).encode()).hexdigest()[:16]
    final = destination / run_id
    if final.exists():
        raise FileExistsError(f"Existing result {final}. Use --output to replay elsewhere.")
    destination.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=destination) as temp:
        out = Path(temp) / "run"
        out.mkdir()
        ledger.drop(columns="URL").to_csv(out / "ledger.csv", index=False)
        sample = ledger.loc[ledger.cohort.ne("excluded")].copy()
        sample[["source_record", "cohort", "group_id", "URL", "label"]].to_csv(out / "sample.csv", index=False)
        audit["sample_sha256"] = fingerprint(out / "sample.csv")
        predictions = score(sample)
        detail = predictions.merge(sample.drop(columns=["URL", "group_id", "label"]), on="source_record",
                                   validate="many_to_one")
        detail.to_csv(out / "predictions.csv", index=False)
        (out / "manifest.json").write_text(json.dumps(audit, indent=2), encoding="utf-8")
        report(ledger, detail, out)
        out.rename(final)
    return final


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshots", nargs="+", type=Path)
    parser.add_argument("--output", type=Path, default=Path("results/evaluation/phase4e"))
    parser.add_argument("--phishing-published-after", help="Optional ISO timestamp with offset for a later feed window")
    args = parser.parse_args()
    after = timestamp(args.phishing_published_after)
    if args.phishing_published_after and not after:
        parser.error("Use an ISO timestamp with a time zone")
    print(run(args.snapshots, args.output, published_after=after))
