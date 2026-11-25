# Phase 4D detection coverage improvement

**Subsequent evaluation.** Phase 4E evaluated this frozen profile externally, and the project selected it as its final engine. The development findings below describe the evidence available when Phase 4D was completed. [Final independent evaluation](PHASE4E.md)

At score ≥30 on grouped PhiUSIIL development validation, Phase 4D caught **596 additional phishing URLs across 517 domain groups**, at the cost of **17 additional false positives across 17 groups**. Recall increased from 13.97% to 18.04% and FPR from 0.65% to 0.73%. Of the additional detections, 388 previously scored zero. This comparison uses the historical development validation partition. Independent Phase 4D performance remains unknown.

## Cohort and controls

The investigation resumed from the saved discovery measurements and individual candidate screen. Those measurements came from `phase4b.development_rows(dataset, "explore")` on the fingerprinted original PhiUSIIL CSV. The outer split used seed 42 and the original registrable-domain/normalized-host groups with private suffix boundaries. A second deterministic group hash split the development pool. The 800-URL test sample and Phase 4C cohort played no role in rule selection, scoring or threshold decisions. [Grouping protocol](PHASE4B.md) · [Historical external evidence for Phase 4B](PHASE4C.md)

| Partition | Selected | Scored phishing | Scored legitimate | Parser rejections | Scored groups |
|---|---:|---:|---:|---:|---:|
| Discovery | 149,285 | 62,807 | 86,473 | 5 | 126,771 |
| Development validation | 36,112 | 14,626 | 21,486 | 0 | 31,453 |

The validator verifies the corpus and frozen code fingerprints, discovery cache checksum, development partition membership and separation of record IDs and groups. Every validation row was scored by all three engines. All **72,224** historical profile/record pairs matched the Phase 4B archive for group, label, validity, score, risk level and rule IDs. Prior phases had already reported aggregate performance on this validation partition, so this is a within-corpus comparison.

## What the historical rules miss

The baseline assigns 5 points for HTTP, 25 for an IP literal, 10 for length, 10 for contextual keywords, 15 for subdomain depth, 25 for suspicious characters, 20 for configured brand tokens and 5 for an internationalized hostname. Phase 4B adds 30 points for R09’s digit density or long multiply hyphenated registrable label. In discovery, **22,510 phishing URLs triggered no Phase 4B rules** and **29,301 triggered only HTTP**. R09 misses purely numeric labels and many labels with frequent letter/digit changes or long runs of consonants. Conversely, many ordinary domain names contain long words and have high character entropy. [Rule definitions](README.md#detection-rules)

All 86,473 legitimate discovery URLs had HTTPS, a root/empty path and no query. Only 16,375 phishing discovery URLs had that combination. We examined gains on that common URL shape, checked support across distinct groups, and retained Phase 4B’s working ceiling of 1% observed discovery FPR. The five discovery group folds are descriptive stability checks on the selected design. The validation partition was scored after selection.

## Rule selection

The following counts are incremental against Phase 4B at ≥30 on discovery. Each row tries a standalone 30-point candidate with precedence for R09. Counts overlap across candidates.

| Candidate | Additional phishing | Additional legitimate | Decision |
|---|---:|---:|---|
| Entirely numeric registrable label, length ≥6 | 636 | 1 | Keep. Adds 384 phishing groups. Longer minima discard most matches. |
| ≥3 adjacent letter/digit transitions | 1,529 | 22 | Keep. Adds 1,321 groups, including 850 additional URLs of the common HTTPS/root shape. Hyphens break adjacency. |
| ≥7 consecutive ASCII consonants, excluding y | 910 | 20 | Keep. Adds 797 groups. Widening to six adds 2,519 phishing but also 179 legitimate URLs relative to Phase 4B. |
| Character entropy ≥3.5 bits | 4,861 | 5,672 | Reject. Ordinary names frequently match. Even at entropy ≥4, adding it to the broader six-consonant/numeric/transition union recovered only 28 further phishing URLs for 14 additional false positives. |
| Registrable label length ≥20 | 3,502 | 3,877 | Reject. Population FPR exceeded 5%. |
| Longest subdomain label ≥16 | 3,892 | 37 | Defer. Only 2,411 legitimate examples had a label above three characters in the subdomain or multiple subdomain labels. Within that subset, 37 matched (1.53%). Long service and tenant names need representative controls. |
| Four or more path segments / embedded HTTP(S) query value | 2,369 / 121 | 0 / 0 | Defer. The legitimate source offers no comparable path/query negatives. |

We also screened repeated characters, mixed hexadecimal labels, deeper hostnames, domain-like text in subdomains, long segments, encoded paths and combinations. One relaxed combination allowed a six-consonant run alongside a digit. Of its **820 extra matches** beyond the chosen union, **764 shared one exact consonant sequence**. Distinct registered domains can carry related templates. This sensitivity analysis favored the narrower seven-character boundary. Candidate screening and combination selection were exploratory on discovery. [Single-candidate counts](results/evaluation/phase4d/single_candidates.csv) · [Combination and ablation results](results/evaluation/phase4d/combined_candidates.csv)

**R10, Unusual Domain Label Sequences.** Add 30 points once when any selected pattern matches the ASCII registrable label. Punycode labels, IPs, unresolved suffixes, subdomains, paths and query values are outside its scope. R09 takes precedence so two descriptions of the same registrable label cannot produce a High Risk score by themselves. Explanations give observed counts. Configuration lives in `SequenceSettings`. Earlier profiles keep their original interface and weights.

The union recovered 2,641 discovery phishing URLs across 2,142 groups and added 43 false positives. Of the recoveries, 1,630 had scored zero and 1,103 had the common HTTPS/root shape. Phase 4D FPR across five hash-defined discovery folds ranged from 0.74% to 0.87%. These folds share the discovery process. [Fold diagnostics](results/evaluation/phase4d/discovery_folds.csv)

## Weights and risk categories

At the fixed primary cutoff of 30, R10 weights of 15, 20, 25 and 30 added 70, 108, 1,011 and 2,641 discovery phishing detections, respectively. The first three weights added zero false positives and recovered no score-zero cases. Weight 30 admitted 43 additional false positives while keeping total discovery FPR at 0.78%. This operating choice lets an observed R10 pattern qualify for review on its own.

Lowering the primary cutoff from 30 to 25 added 91 discovery phishing detections, only five on the common HTTPS/root shape. Lowering it to 20 added 593, including 19 on that shape. The dependence on URL structures absent among legitimate controls weakens the case for moving the boundary.

For Phase 4D, cutoffs 35, 40, 45, 50, 55 and 60 flagged 3,428, 843, 325, 153, 6 and 0 discovery phishing URLs. None flagged a legitimate discovery URL. Only 149, 149, 11, 6, 0 and 0 of those detections, respectively, had the common HTTPS/root shape. A 30-point domain signal with HTTP supplies only 35 points. Accumulating 60 requires further signals which rarely co-occur. We retained **Low Risk 0–29, Suspicious 30–59 and High Risk 60–100**. The upper band indicates accumulated evidence. These data cannot calibrate its probability of phishing, and zero is consistent with a phishing URL. [Discovery threshold and weight sweep](results/evaluation/phase4d/operating_points.csv)

## Three-profile comparison

Phishing is positive. Metrics below use scored URLs. A zero denominator is undefined. Discovery scores come from recorded historical rule activations and the candidate formula. Validation calls the three production profiles directly. Separate regression cases verify agreement between these paths.

| Discovery ≥30 | TP / FP / TN / FN | Accuracy | Precision | Recall | F1 | FPR | FNR |
|---|---|---:|---:|---:|---:|---:|---:|
| Original baseline | 429 / 0 / 86,473 / 62,378 | 58.21% | 100.00% | 0.68% | 1.36% | 0.00% | 99.32% |
| Phase 4B | 8,201 / 634 / 85,839 / 54,606 | 63.00% | 92.82% | 13.06% | 22.89% | 0.73% | 86.94% |
| Phase 4D | 10,842 / 677 / 85,796 / 51,965 | 64.74% | 94.12% | 17.26% | 29.17% | 0.78% | 82.74% |

| Development validation | TP / FP / TN / FN | Accuracy | Precision | Recall | F1 | FPR | FNR |
|---|---|---:|---:|---:|---:|---:|---:|
| Original baseline ≥30 | 128 / 0 / 21,486 / 14,498 | 59.85% | 100.00% | 0.88% | 1.74% | 0.00% | 99.12% |
| Phase 4B ≥30 | 2,043 / 140 / 21,346 / 12,583 | 64.77% | 93.59% | 13.97% | 24.31% | 0.65% | 86.03% |
| Phase 4D ≥30 | 2,639 / 157 / 21,329 / 11,987 | 66.37% | 94.38% | 18.04% | 30.30% | 0.73% | 81.96% |
| Original baseline ≥60 | 0 / 0 / 21,486 / 14,626 | 59.50% | Undefined | 0.00% | 0.00% | 0.00% | 100.00% |
| Phase 4B ≥60 | 3 / 0 / 21,486 / 14,623 | 59.51% | 100.00% | 0.02% | 0.04% | 0.00% | 99.98% |
| Phase 4D ≥60 | 3 / 0 / 21,486 / 14,623 | 59.51% | 100.00% | 0.02% | 0.04% | 0.00% | 99.98% |

The paired validation recall gain was **4.07 percentage points** (approximate 95% interval 3.59–4.56 points). FPR increased **0.079 percentage points** (0.042–0.117 points). The intervals use URL-weighted differences in decisions and a domain-cluster sandwich standard error within each actual class. They exclude source bias, feature-selection uncertainty and cross-domain campaign dependence. On the common HTTPS/root shape, recall rose from 1,221/3,716 (32.86%) to 1,497/3,716 (40.29%). [All metrics and fingerprints](results/evaluation/phase4d/validation-verified/comparison.json)

**False positives.** R09 accounted for the original 140. The 17 added legitimate URLs all previously scored zero. Eight matched letter/digit transitions, eight the consonant run, and one the numeric-label condition. Acronyms, numeric naming conventions and languages with different spelling patterns can satisfy these tests.

**False negatives.** No previously detected phishing URL fell below 30. Among the 596 recoveries, 388 previously scored 0, 196 scored 5, eight scored 10 and four scored 20. Of 11,987 remaining misses, 4,417 had zero triggers and 7,088 triggered HTTP alone. A phishing page on an ordinary-looking URL can provide little evidence in its text. [Validation error counts](results/evaluation/phase4d/validation-verified/errors.csv)

## Reproduction and verification

Use the pinned environment, the original PhiUSIIL CSV and the archived Phase 4B validation predictions. The latter can also be produced using the Phase 4B reproduction instructions in a fresh workspace. The dashboard uses the final `detector.analyze_url()` entry point. Historical Phase 4B comparisons use `detector.analyze_url_phase4b()`. Current replays verify the consolidated source files, and the archived manifests retain their original fingerprints.

```powershell
# From this workspace, reuse the completed discovery measurements.
.\.venv\Scripts\python.exe phase4d_validate.py --output results/evaluation/phase4d/replay-validation

# For a clean reproduction, use a new output directory for both steps.
.\.venv\Scripts\python.exe phase4d_explore.py --output results/evaluation/phase4d-replay
.\.venv\Scripts\python.exe phase4d_validate.py --discovery results/evaluation/phase4d-replay --output results/evaluation/phase4d-replay/validation
.\.venv\Scripts\python.exe -m pytest -q
```

The discovery script can produce the combination, threshold and sensitivity tables from the saved parquet with `--review-saved`. Validation writes paired scores, score frequencies, errors, group overlap, settings, metrics and SHA-256 fingerprints. The initial validation and verification replay produced the same prediction CSV, SHA-256 `1c00fb859683b4e616dac5ac1ad0c11097b3aeaf2581719d3a948e841c52146c`.

The full suite passed **166 tests**. Coverage includes R10 boundaries and configuration, overlap precedence, IDNA and private suffixes, invalid inputs, offline execution, CLI JSON, historical profiles, scoring-formula agreement and Streamlit submission/rendering of a newly detected URL.

## Next independent evaluation

Freeze the three implementations and both operating thresholds. Collect fresh, dated, verified phishing URLs from more than one reporting channel and genuinely reviewed legitimate full URLs from multiple sectors. Include numeric brands, abbreviations, different languages, tenant/service names, and actual authentication, search and redirect URLs. Maintain provenance and separate representative sampling from deliberate challenge cases. Exclude domain groups used by PhiUSIIL and Phase 4C, document source and campaign concentration, and score all three profiles on the same records. Report paired recall/FPR changes with group-aware intervals, coverage and source-specific rates. Estimating deployment precision also requires a defensible deployment prevalence.
