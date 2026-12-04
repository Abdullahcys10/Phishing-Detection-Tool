"""Stage 3 Round 2: test the Round 1 candidates on harder legitimate URLs. See STAGE3_ROUND2.md."""

import argparse
import json
from pathlib import Path

import pandas as pd

from evaluate import fingerprint
from phase4c import check_freeze
import stage3_legit
from stage3_rules import CANDIDATES, WEIGHTS
from stage3_run import CUTOFF, MAX_ADDED_FPR, MAX_ADDED_SOURCE_FPR, MIN_GAIN, MIN_LEGITIMATE, MIN_PHISHING
from stage3_run import OUTPUT, ROOT, flags, intervals, score


EXTRA = ["deep_links", "gsa_hosts"]
NAMES = [name for name in CANDIDATES if name[0] in "123"]
CODE = ("STAGE3_PROTOCOL.md", "STAGE3_ROUND2.md", "stage3_collect.py", "stage3_legit.py", "stage3_rules.py",
        "stage3_run.py", "stage3_round2.py", "detector.py", "config.py")


def measure(rows, flagged):
    rate = flagged.groupby([rows.label, rows.source]).agg(["mean", "size", "sum"])
    phishing, legitimate = rate.loc[0], rate.loc[1]
    pooled = legitimate.drop(EXTRA)
    tp, fp = int(phishing["sum"].sum()), int(pooled["sum"].sum())
    fn, tn = int(phishing["size"].sum()) - tp, int(pooled["size"].sum()) - fp
    return dict(tp=tp, fn=fn, fp=fp, tn=tn, precision=tp / (tp + fp), f1=2 * tp / (2 * tp + fp + fn),
                recall_macro=float(phishing.loc[phishing["size"] >= MIN_PHISHING, "mean"].mean()),
                recall_pooled=tp / (tp + fn), fpr_pooled=fp / (fp + tn),
                fpr_macro=float(pooled.loc[pooled["size"] >= MIN_LEGITIMATE, "mean"].mean()),
                recall_by_source=phishing["mean"].to_dict(), fpr_by_source=legitimate["mean"].to_dict(),
                sizes=legitimate["size"].astype(int).to_dict())


def by_category(rows, flagged):
    new = rows.tags.ne("") & rows.label.eq(1)
    tags = rows.loc[new, "tags"].str.split().explode()
    return flagged.loc[tags.index].groupby(tags.values).agg(["sum", "size"]).astype(int)


def compare(rows, configuration):
    before, after = rows.base >= CUTOFF, flags(rows, configuration)
    b, a = measure(rows, before), measure(rows, after)
    sources = {s: a["fpr_by_source"][s] - b["fpr_by_source"][s] for s in b["sizes"]}
    category = by_category(rows, after)
    category["added"] = category["sum"] - by_category(rows, before)["sum"]
    large = category.loc[category["size"] >= MIN_LEGITIMATE]
    within = (a["fpr_pooled"] - b["fpr_pooled"] <= MAX_ADDED_FPR
              and all(v <= MAX_ADDED_SOURCE_FPR for s, v in sources.items() if b["sizes"][s] >= MIN_LEGITIMATE)
              and bool((large.added / large["size"] <= MAX_ADDED_SOURCE_FPR).all()))
    return dict(a, gain_macro=a["recall_macro"] - b["recall_macro"], gain_pooled=a["recall_pooled"] - b["recall_pooled"],
                added_fpr_pooled=a["fpr_pooled"] - b["fpr_pooled"], added_fpr_macro=a["fpr_macro"] - b["fpr_macro"],
                added_fp=a["fp"] - b["fp"], added_fpr_by_source=sources,
                gain_by_source={s: v - b["recall_by_source"][s] for s, v in a["recall_by_source"].items()},
                categories=category.reset_index(names="category").to_dict("records"), within_limits=bool(within))


def run(out):
    if out.exists():
        raise SystemExit(f"Results already exist at {out}. Choose a fresh --output directory.")
    check_freeze()
    new, counts = stage3_legit.build()
    old = pd.read_csv(OUTPUT / "development.csv", keep_default_na=False).assign(tags="")
    out.mkdir(parents=True)
    new.to_csv(out / "new_legitimate.csv", index=False)
    rows = score(pd.concat([old, new], ignore_index=True))
    log, chosen = [], []
    for name in NAMES:
        results = []
        for variant in CANDIDATES[name]:
            for weight in WEIGHTS:
                configuration = [(f"{name}|{variant}", weight)]
                results.append((configuration, compare(rows, configuration)))
        eligible = [r for r in results if r[1]["within_limits"]]
        best = max(eligible, key=lambda r: r[1]["gain_macro"]) if eligible else None
        log += [dict(rule=c[0][0], weight=c[0][1], selected=bool(best and c == best[0]), **r) for c, r in results]
        if best and best[1]["gain_macro"] > 0 and sum(v > 0 for v in best[1]["gain_by_source"].values()) >= 2:
            chosen.append(best)
    combination = list(chosen)
    while combination and not compare(rows, [c[0][0] for c in combination])["within_limits"]:
        combination.remove(min(combination, key=lambda c: c[1]["gain_macro"] / max(c[1]["added_fpr_pooled"], 1e-9)))
    final = [c[0][0] for c in combination]
    combined = compare(rows, final)
    domains = rows.loc[rows.source.ne("gsa_hosts")]
    interval = intervals(domains, final, 0.95)
    ready = combined["within_limits"] and combined["gain_macro"] >= MIN_GAIN and interval["gain_interval"][0] > 0
    result = dict(hashes={name: fingerprint(ROOT / name) for name in CODE},
                  data=fingerprint(out / "new_legitimate.csv"),
                  counts={k: {str(i): int(n) for i, n in v.items()} for k, v in counts.items()},
                  baseline=measure(rows, rows.base >= CUTOFF),
                  baseline_categories=by_category(rows, rows.base >= CUTOFF).reset_index(names="category").to_dict("records"),
                  baseline_fpr_upper=intervals(domains, [], 0.95)["fpr_upper"], experiments=log,
                  advancing=[c[0][0] for c in chosen], combination=final, combined=combined, interval=interval,
                  ready_for_validation=bool(ready))
    (out / "round2.json").write_text(json.dumps(result, indent=2), encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("results/evaluation/stage3-round2"))
    run(parser.parse_args().output)
