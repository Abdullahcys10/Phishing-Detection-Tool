"""Descriptive checks run after Stage 3 Round 2 was scored. They do not change any selection."""

import json
from pathlib import Path
import re
import tempfile

import pandas as pd

import stage3_legit
import stage3_round2
from stage3_run import CUTOFF, MAX_ADDED_FPR, MAX_ADDED_SOURCE_FPR, MIN_LEGITIMATE, OUTPUT, flags, score


RESULTS = Path("results/evaluation/stage3-round2")
ROUND1 = [("1 subdomain structure|patterns", 30), ("2 embedded domain|dotted_or_hyphen", 30), ("3 brand impersonation|any", 30)]
CEILING = [(f"{name}|{variant}", 30) for name in stage3_round2.NAMES for variant in stage3_round2.CANDIDATES[name]]
STRICT_LOGIN = re.compile(r"(?<![a-z])(log-?in|log-?on|sign-?in|password|accounts?|auth|sso)(?![a-z])", re.IGNORECASE)
NONPUBLIC = re.compile(r"(?<![a-z])(dev|devel|test|tst|stage|staging|stg|uat|qa|sat|preprod|sandbox|review)(?![a-z])")
KEYS = ("gain_macro", "gain_pooled", "added_fp", "added_fpr_pooled", "added_fpr_macro", "precision", "f1", "within_limits")


def transfer(experiments):
    """Protocol section 4: select without one phishing source, then report the gain on it."""
    out = []
    for name in stage3_round2.NAMES:
        eligible = [e for e in experiments if e["rule"].startswith(name + "|") and e["within_limits"]]
        for source in experiments[0]["gain_by_source"]:
            if eligible:
                pick = max(eligible, key=lambda e: sum(v for s, v in e["gain_by_source"].items() if s != source))
                out.append(dict(candidate=name, left_out=source, chosen=[pick["rule"], pick["weight"]],
                                gain=pick["gain_by_source"][source]))
    return out


def without_category_limit(rows, experiments):
    """What selection would give if only the Round 1 overall and source limits applied."""
    def passes(e):
        return e["added_fpr_pooled"] <= MAX_ADDED_FPR and all(
            v <= MAX_ADDED_SOURCE_FPR for s, v in e["added_fpr_by_source"].items() if e["sizes"][s] >= MIN_LEGITIMATE)
    picks = []
    for name in stage3_round2.NAMES:
        eligible = [e for e in experiments if e["rule"].startswith(name + "|") and passes(e)]
        if eligible:
            pick = max(eligible, key=lambda e: e["gain_macro"])
            picks.append((pick["rule"], pick["weight"]))
    r = stage3_round2.compare(rows, picks)
    return {k: r[k] for k in KEYS} | dict(configuration=picks, within_source_limits=passes(r))


def main():
    old = pd.read_csv(OUTPUT / "development.csv", keep_default_na=False).assign(tags="")
    new = pd.read_csv(RESULTS / "new_legitimate.csv", keep_default_na=False)
    rows = score(pd.concat([old, new], ignore_index=True))
    out = {}
    for title, configuration in (("round1_combination", ROUND1), ("all_variants_no_limits", CEILING)):
        r = stage3_round2.compare(rows, configuration)
        out[title] = {k: r[k] for k in KEYS} | dict(added_fpr_by_source=r["added_fpr_by_source"], categories=r["categories"])
    main_run = json.loads((RESULTS / "round2.json").read_text(encoding="utf-8"))
    out["leave_one_phishing_source_out"] = transfer(main_run["experiments"])
    out["without_category_limit"] = without_category_limit(rows, main_run["experiments"])
    hosts = rows.loc[rows.source.eq("gsa_hosts")]
    hit = hosts.loc[flags(hosts, ROUND1[:1]) & (hosts.base < CUTOFF)]
    out["gsa_hosts_added_by_patterns"] = dict(
        urls=len(hit), domains=int(hit.group_id.nunique()),
        nonpublic_looking=int(hit.URL.str.contains(NONPUBLIC).sum()),
        all_nonpublic_looking=int(hosts.URL.str.contains(NONPUBLIC).sum()))
    stage3_legit.LOGIN = STRICT_LOGIN
    with tempfile.TemporaryDirectory() as folder:
        stage3_round2.run(Path(folder) / "strict")
        strict = json.loads((Path(folder) / "strict/round2.json").read_text(encoding="utf-8"))
    out["strict_login"] = dict(
        same_advancing=strict["advancing"] == main_run["advancing"], same_combination=strict["combination"] == main_run["combination"],
        same_limits=[e["within_limits"] for e in strict["experiments"]] == [e["within_limits"] for e in main_run["experiments"]],
        selected=strict["counts"]["selected"], categories=strict["counts"]["selected by category"],
        gain_macro=strict["combined"]["gain_macro"], ready=strict["ready_for_validation"])
    (RESULTS / "checks.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
