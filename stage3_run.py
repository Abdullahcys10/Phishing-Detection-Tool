"""Run Stage 3 experiments: select on development data, then score validation once. See STAGE3_PROTOCOL.md."""

import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd
from scipy.stats import beta

from detector import analyze_url
from evaluate import fingerprint
from phase4c import check_freeze
import stage3_data
from stage3_rules import CANDIDATES, WEIGHTS
from url_features import parse_url


ROOT = Path(__file__).resolve().parent
OUTPUT = Path("results/evaluation/stage3")
CUTOFF = 30
MIN_PHISHING, MIN_LEGITIMATE = 300, 500
MAX_ADDED_FPR, MAX_ADDED_SOURCE_FPR, MAX_FPR_BOUND, MIN_GAIN = 0.0025, 0.005, 0.01, 0.03


def hashes():
    return {name: fingerprint(ROOT / name) for name in
            ("STAGE3_PROTOCOL.md", "stage3_data.py", "stage3_rules.py", "stage3_run.py", "detector.py", "config.py")}


def score(rows):
    rows = rows.copy()
    rows["base"] = [analyze_url(url)["risk_score"] for url in rows.URL]
    features = [parse_url(url) for url in rows.URL]
    for candidate, variants in CANDIDATES.items():
        for variant, rule in variants.items():
            rows[f"{candidate}|{variant}"] = [bool(rule(f)) for f in features]
    return rows


def flags(rows, configuration):
    total = rows.base.copy()
    for rule, weight in configuration:
        total += weight * rows[rule]
    return total >= CUTOFF


def measure(rows, flagged):
    rate = flagged.groupby([rows.label, rows.source]).agg(["mean", "size", "sum"])
    phishing = rate.loc[0]
    legitimate = rate.loc[1]
    pooled = legitimate.drop("deep_links")
    recall = phishing.loc[phishing["size"] >= MIN_PHISHING, "mean"]
    main = rows.source.ne("deep_links")
    tp, fn = int(phishing["sum"].sum()), int((phishing["size"] - phishing["sum"]).sum())
    fp, n = int(pooled["sum"].sum()), int(pooled["size"].sum())
    return dict(recall=float(recall.mean()), fpr=fp / n, tp=tp, fn=fn, fp=fp, tn=n - fp,
                precision=tp / (tp + fp), f1=2 * tp / (2 * tp + fp + fn),
                recall_by_source=phishing["mean"].to_dict(), fpr_by_source=legitimate["mean"].to_dict(),
                legitimate_sizes=legitimate["size"].to_dict(), records=int(main.sum()))


def change(rows, configuration):
    """Compare a configuration with the frozen baseline on identical rows."""
    before, after = measure(rows, rows.base >= CUTOFF), measure(rows, flags(rows, configuration))
    by_source = {s: after["fpr_by_source"][s] - before["fpr_by_source"][s] for s, n in before["legitimate_sizes"].items()}
    gated = {s: v for s, v in by_source.items() if before["legitimate_sizes"][s] >= MIN_LEGITIMATE}
    return dict(after, gain=after["recall"] - before["recall"], added_fpr=after["fpr"] - before["fpr"],
                gain_by_source={s: v - before["recall_by_source"][s] for s, v in after["recall_by_source"].items()},
                added_fpr_by_source=by_source,
                within_limits=bool(after["fpr"] - before["fpr"] <= MAX_ADDED_FPR
                                   and max(gated.values()) <= MAX_ADDED_SOURCE_FPR))


def best(rows, candidate):
    """Choose the eligible variant and weight with the largest gain. Earlier variants and 30 points win ties."""
    options = [((f"{candidate}|{variant}", weight),) for variant in CANDIDATES[candidate] for weight in WEIGHTS]
    results = [(option, change(rows, option)) for option in options]
    eligible = [r for r in results if r[1]["within_limits"]]
    return (max(eligible, key=lambda r: r[1]["gain"]) if eligible else None), results


def develop(out):
    if out.exists():
        raise SystemExit(f"Results already exist at {out}. Choose a fresh --output directory.")
    check_freeze()
    rows, counts = stage3_data.build()
    out.mkdir(parents=True)
    for partition, part in rows.groupby("partition"):
        part.to_csv(out / f"{partition}.csv", index=False)
    dev = score(rows.loc[rows.partition.eq("development")].reset_index(drop=True))
    log, advancing, transfer = [], [], []
    for candidate in CANDIDATES:
        choice, results = best(dev, candidate)
        for ((rule, weight),), r in results:
            log.append(dict(rule=rule, weight=weight, selected=bool(choice and choice[0] == ((rule, weight),)), **r))
        if choice and choice[1]["gain"] > 0 and sum(v > 0 for v in choice[1]["gain_by_source"].values()) >= 2:
            advancing.append(choice)
        for source in dev.loc[dev.label.eq(0), "source"].unique():
            held = dev.source.eq(source) & dev.label.eq(0)
            pick, _ = best(dev.loc[~held], candidate)
            transfer.append(dict(candidate=candidate, left_out=source, chosen=str(pick[0][0]) if pick else None,
                                 gain=change(dev, pick[0])["gain_by_source"][source] if pick else None))
    removed = []
    combination = list(advancing)
    while combination and not change(dev, [c[0][0] for c in combination])["within_limits"]:
        worst = min(combination, key=lambda c: c[1]["gain"] / max(c[1]["added_fpr"], 1e-9))
        combination.remove(worst)
        removed.append(worst[0][0])
    selection = dict(hashes=hashes(), data={p: fingerprint(out / f"{p}.csv") for p in ("development", "validation")},
                     individual=[c[0][0] for c in advancing], combination=[c[0][0] for c in combination],
                     removed_from_combination=removed)
    result = dict(selection, baseline=measure(dev, dev.base >= CUTOFF), transfer=transfer, experiments=log,
                  combined=change(dev, selection["combination"]),
                  counts={k: {"/".join(map(str, i)): int(n) for i, n in v.items()} for k, v in counts.items()})
    (out / "development.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    (out / "selection.json").write_text(json.dumps(selection, indent=2), encoding="utf-8")


def intervals(rows, configuration, level):
    """Bootstrap campaign clusters for the paired recall gain; exact one-sided bound for FPR."""
    phishing = rows.label.eq(0)
    sizes = rows.loc[phishing].groupby("source").size()
    sources = sizes.index[sizes >= MIN_PHISHING]
    gained = flags(rows, configuration).astype(int) - (rows.base >= CUTOFF).astype(int)
    part = rows.loc[phishing & rows.source.isin(sources), ["cluster", "source"]].assign(gained=gained)
    n = part.pivot_table(index="cluster", columns="source", values="gained", aggfunc="size", fill_value=0)
    g = part.pivot_table(index="cluster", columns="source", values="gained", aggfunc="sum", fill_value=0)
    rng = np.random.default_rng(20261204)
    weights = rng.multinomial(len(n), np.full(len(n), 1 / len(n)), size=2000)
    gains = ((weights @ g.to_numpy()) / (weights @ n.to_numpy())).mean(axis=1)
    tail = (1 - level) / 2
    r = measure(rows, flags(rows, configuration))
    return dict(gain_interval=np.quantile(gains, [tail, 1 - tail]).tolist(),
                fpr_upper=float(beta.ppf(level, r["fp"] + 1, r["tn"])))


def validate(out):
    selection = json.loads((out / "selection.json").read_text(encoding="utf-8"))
    target = out / "validation.json"
    if target.exists():
        raise SystemExit("Validation was already scored. The protocol allows one run.")
    if selection["hashes"] != hashes() or selection["data"]["validation"] != fingerprint(out / "validation.csv"):
        raise SystemExit("The protocol, code or validation data changed after selection.")
    check_freeze()
    rows = score(pd.read_csv(out / "validation.csv", keep_default_na=False))
    configurations = {c[0]: [c] for c in selection["individual"]}
    configurations["combination"] = selection["combination"]
    level = 1 - 0.05 / len(configurations)
    results = {}
    for name, configuration in configurations.items():
        r = dict(change(rows, configuration), **intervals(rows, configuration, level))
        r["passes"] = bool(r["within_limits"] and r["gain"] >= MIN_GAIN and r["gain_interval"][0] > 0
                           and r["fpr_upper"] <= MAX_FPR_BOUND)
        results[name] = r
    baseline = dict(measure(rows, rows.base >= CUTOFF), fpr_upper=intervals(rows, [], level)["fpr_upper"])
    target.write_text(json.dumps(dict(selection=selection, level=level, baseline=baseline, results=results), indent=2),
                      encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=("develop", "validate"))
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args()
    (develop if args.stage == "develop" else validate)(args.output)
