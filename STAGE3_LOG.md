# Stage 3 experiment log

Follows `STAGE3_PROTOCOL.md`. Figures are generated from `results/evaluation/stage3/development.json`. Phishing is the positive class and the cutoff is 30.

## Round 1: December 4, 2026

**Outcome: no change to the detector.** The combined rules gained 2.27 percentage points of recall on development data, below the required 3.00. Validation was not scored, so it remains available.

### Baseline and combination (development data)

| Detector | TP | FN | FP | TN | Recall (source mean) | Precision | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Frozen R01–R10 | 1782 | 5285 | 72 | 7256 | 20.71% | 96.12% | 39.95% | 0.98% |
| With the three advancing rules | 1959 | 5108 | 78 | 7250 | 22.97% | 96.17% | 43.04% | 1.06% |

| Source | Baseline | Combination |
|---|---:|---:|
| phishtank (recall) | 35.33% | 37.53% |
| phishvn (recall) | 4.22% | 5.62% |
| phiusiil (recall) | 22.57% | 25.77% |
| deep_links (FPR) | 0.00% | 0.07% |
| medlineplus (FPR) | 0.00% | 0.00% |
| phishvn (FPR) | 1.83% | 1.97% |
| phiusiil (FPR) | 0.57% | 0.60% |
| services (FPR) | 0.00% | 0.08% |

### Every configuration tested

Changes are percentage points relative to the baseline.

| Rule | Points | Recall gain | PhishTank | PhishVN | PhiUSIIL | Added FPR | Added deep-link FPR | Within FPR limits | Selected |
|---|---:|---:|---:|---:|---:|---:|---:|---|---|
| 1 subdomain structure: patterns | 30 | +1.61 | +2.03 | +0.09 | +2.70 | +0.04 | +0.07 | yes | yes |
| 1 subdomain structure: patterns | 15 | +0.17 | +0.13 | +0.00 | +0.37 | +0.00 | +0.00 | yes |  |
| 1 subdomain structure: length_16 | 30 | +2.05 | +2.57 | +0.09 | +3.50 | +0.10 | +0.61 | no |  |
| 1 subdomain structure: length_16 | 15 | +0.14 | +0.13 | +0.00 | +0.30 | +0.00 | +0.00 | yes |  |
| 1 subdomain structure: length_24 | 30 | +0.68 | +0.93 | +0.00 | +1.10 | +0.01 | +0.07 | yes |  |
| 1 subdomain structure: length_24 | 15 | +0.06 | +0.10 | +0.00 | +0.07 | +0.00 | +0.00 | yes |  |
| 2 embedded domain: dotted | 30 | +0.45 | +0.00 | +1.22 | +0.13 | +0.00 | +0.00 | yes |  |
| 2 embedded domain: dotted | 15 | +0.01 | +0.00 | +0.00 | +0.03 | +0.00 | +0.00 | yes |  |
| 2 embedded domain: dotted_or_hyphen | 30 | +0.48 | +0.03 | +1.22 | +0.20 | +0.00 | +0.00 | yes | yes |
| 2 embedded domain: dotted_or_hyphen | 15 | +0.02 | +0.03 | +0.00 | +0.03 | +0.00 | +0.00 | yes |  |
| 3 brand impersonation: subdomain | 30 | +0.14 | +0.10 | +0.00 | +0.33 | +0.00 | +0.00 | yes |  |
| 3 brand impersonation: subdomain | 15 | +0.03 | +0.00 | +0.00 | +0.10 | +0.00 | +0.00 | yes |  |
| 3 brand impersonation: joined | 30 | +0.09 | +0.03 | +0.09 | +0.13 | +0.04 | +0.00 | yes |  |
| 3 brand impersonation: joined | 15 | +0.00 | +0.00 | +0.00 | +0.00 | +0.00 | +0.00 | yes |  |
| 3 brand impersonation: lookalike | 30 | +0.02 | +0.07 | +0.00 | +0.00 | +0.00 | +0.00 | yes |  |
| 3 brand impersonation: lookalike | 15 | +0.00 | +0.00 | +0.00 | +0.00 | +0.00 | +0.00 | yes |  |
| 3 brand impersonation: any | 30 | +0.24 | +0.17 | +0.09 | +0.47 | +0.04 | +0.00 | yes | yes |
| 3 brand impersonation: any | 15 | +0.03 | +0.00 | +0.00 | +0.10 | +0.00 | +0.00 | yes |  |
| 4 homograph: brand | 30 | +0.00 | +0.00 | +0.00 | +0.00 | +0.00 | +0.00 | yes | yes |
| 4 homograph: brand | 15 | +0.00 | +0.00 | +0.00 | +0.00 | +0.00 | +0.00 | yes |  |
| 4 homograph: mixed_script | 30 | +0.00 | +0.00 | +0.00 | +0.00 | +0.00 | +0.00 | yes |  |
| 4 homograph: mixed_script | 15 | +0.00 | +0.00 | +0.00 | +0.00 | +0.00 | +0.00 | yes |  |
| 5 url encoding: double | 30 | +0.00 | +0.00 | +0.00 | +0.00 | +0.00 | +0.00 | yes | yes |
| 5 url encoding: double | 15 | +0.00 | +0.00 | +0.00 | +0.00 | +0.00 | +0.00 | yes |  |
| 5 url encoding: alphanumeric | 30 | +0.00 | +0.00 | +0.00 | +0.00 | +0.00 | +0.00 | yes |  |
| 5 url encoding: alphanumeric | 15 | +0.00 | +0.00 | +0.00 | +0.00 | +0.00 | +0.00 | yes |  |
| 5 url encoding: either | 30 | +0.00 | +0.00 | +0.00 | +0.00 | +0.00 | +0.00 | yes |  |
| 5 url encoding: either | 15 | +0.00 | +0.00 | +0.00 | +0.00 | +0.00 | +0.00 | yes |  |

Homograph and encoding variants were selected by the tie rule only. They gained nothing and did not advance.

### Cross-source check

The configuration was chosen without the named phishing source, then scored on it.

| Candidate | Source left out | Gain on that source |
|---|---|---:|
| 1 subdomain structure | phishtank | +2.03 |
| 1 subdomain structure | phishvn | +0.09 |
| 1 subdomain structure | phiusiil | +2.70 |
| 2 embedded domain | phishtank | +0.03 |
| 2 embedded domain | phishvn | +1.22 |
| 2 embedded domain | phiusiil | +0.20 |
| 3 brand impersonation | phishtank | +0.17 |
| 3 brand impersonation | phishvn | +0.09 |
| 3 brand impersonation | phiusiil | +0.47 |

### Deviations and notes

- **Chronology:** `STAGE3_PROTOCOL.md` was written before Round 1 was scored. Both were committed afterward, in the same commit, so Git does not prove the order. The result file records the protocol's hash.
- **Pooled recall** (all phishing records together) was 25.22% for the baseline and 27.72% for the combination, a gain of 2.50 points. The protocol's criterion uses the source mean, which gained 2.27.
- The baseline was not scored on validation data either. The protocol scores everything there once.
- The development baseline already has an FPR upper bound of 1.19%, above the 1% limit. Rules that only add points cannot lower it. The limit was not changed.
- The full Check Point top ten is published only as an image. The list uses the seven brands named in the text.

### Hashes

| File | SHA-256 |
|---|---|
| `STAGE3_PROTOCOL.md` | `0569322eeea227ded96a4ca833fa307b28cc01c344d87aa5c1fc41df9c4c2b15` |
| `stage3_data.py` | `10cbd1dec209caa5a0006ceb48e9964ca3f4536c9dbbdfdba6b49f8714c8cdb5` |
| `stage3_rules.py` | `cbbd82bccfd9a5f83cdbdbcbcbb1be3470c32d5aa528cd1bd314d4c6154c298d` |
| `stage3_run.py` | `f0219afe68dc647d9cfe8b79788c73e0e0114a7bb549ca85098187fe4cbc4e6d` |
| `detector.py` | `5cef583ffb17f83b55a1d1d03332532f336eb736b84ff07954de5b9fe865527d` |
| `config.py` | `e3cb82fb30e584af218679c904f3fe007bbc160904cd482de533fca207436c8a` |
| `development.csv` | `8aa4a8eae94995c683a295c4a12af8d5d880958d5557ba787b53ecad15e5a5e8` |
| `validation.csv` | `d5eadce82e23372211d151b2c0b4ab99172537cd35c4b25e886881480a686ced` |

Reproduce with `python stage3_run.py develop --output <fresh folder>`.

## Round 2: harder legitimate URLs (December 4, 2026)

**Result: no candidate is ready for validation. The original detector is kept.** Validation and final test data were not scored. The plan is in `STAGE3_ROUND2.md`, written before scoring.

Round 2 added 8,156 legitimate development URLs on 5,700 domains: 3,950 Wikidata, 1,246 GSA, 504 Apple, and 3,000 GSA hostnames (`gsa_hosts`, source and category limits only), 544 of which are also in the GSA set. Phishing data and rules did not change.

### Baseline and combination

The combination is `length_24` at 15 points plus brand `any` at 30.

| | Baseline | Combination |
|---|---:|---:|
| Recall, mean of sources | 20.71% | 20.98% |
| Recall, pooled | 25.22% | 25.54% |
| FPR, mean of sources | 2.77% | 2.80% |
| FPR, pooled | 4.78% | 4.82% |
| Precision | 74.10% | 74.19% |
| F1 | 37.63% | 38.00% |
| TP / FN / FP / TN | 1,782 / 5,285 / 623 / 12,405 | 1,805 / 5,262 / 628 / 12,400 |

Macro recall gain: +0.28 points (95% interval 0.17 to 0.41), against a required 3. The FPR upper bound is 5.10% for the baseline and 5.14% for the combination.

### All configurations

Changes from the baseline, in percentage points. `gsa_hosts` is the added FPR on federal hostnames.

| Variant | Points | Recall, macro | Recall, pooled | Added FP | FPR, pooled | FPR, macro | `gsa_hosts` | Within limits |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| 1 subdomain structure: patterns | 30 | +1.61 | +2.02 | 44 | +0.34 | +0.24 | +2.03 | no |
| 1 subdomain structure: patterns | 15 | +0.17 | +0.21 | 1 | +0.01 | +0.01 | +0.13 | no |
| 1 subdomain structure: length_16 | 30 | +2.05 | +2.59 | 65 | +0.50 | +0.50 | +5.97 | no |
| 1 subdomain structure: length_16 | 15 | +0.14 | +0.18 | 1 | +0.01 | +0.01 | +0.13 | no |
| 1 subdomain structure: length_24 | 30 | +0.68 | +0.86 | 11 | +0.08 | +0.07 | +0.73 | no |
| 1 subdomain structure: length_24 | 15 | +0.06 | +0.07 | 0 | +0.00 | +0.00 | +0.07 | yes |
| 2 embedded domain: dotted | 30 | +0.45 | +0.24 | 5 | +0.04 | +0.02 | +0.00 | no |
| 2 embedded domain: dotted | 15 | +0.01 | +0.01 | 4 | +0.03 | +0.02 | +0.00 | no |
| 2 embedded domain: dotted_or_hyphen | 30 | +0.48 | +0.28 | 5 | +0.04 | +0.02 | +0.00 | no |
| 2 embedded domain: dotted_or_hyphen | 15 | +0.02 | +0.03 | 4 | +0.03 | +0.02 | +0.00 | no |
| 3 brand impersonation: subdomain | 30 | +0.14 | +0.18 | 0 | +0.00 | +0.00 | +0.00 | yes |
| 3 brand impersonation: subdomain | 15 | +0.03 | +0.04 | 0 | +0.00 | +0.00 | +0.00 | yes |
| 3 brand impersonation: joined | 30 | +0.09 | +0.08 | 5 | +0.04 | +0.03 | +0.00 | yes |
| 3 brand impersonation: joined | 15 | +0.00 | +0.00 | 0 | +0.00 | +0.00 | +0.00 | yes |
| 3 brand impersonation: lookalike | 30 | +0.02 | +0.03 | 0 | +0.00 | +0.00 | +0.00 | yes |
| 3 brand impersonation: lookalike | 15 | +0.00 | +0.00 | 0 | +0.00 | +0.00 | +0.00 | yes |
| 3 brand impersonation: any | 30 | +0.24 | +0.28 | 5 | +0.04 | +0.03 | +0.00 | yes |
| 3 brand impersonation: any | 15 | +0.03 | +0.04 | 0 | +0.00 | +0.00 | +0.00 | yes |

### Notes and deviations

- **Sampling bias inflates the FPR.** The `unusual_hostname` category selects nearly the same names that R09 flags. It holds 542 of the 548 baseline false positives on Wikidata. The pooled 4.78% is not an estimate for everyday traffic. The collection query kept only URLs matching a category, so this data cannot give one.
- **Login category.** Its pattern also matched words such as "author". This was noticed before scoring but not fixed until afterward. Rerunning with a stricter pattern gave the same limits, selections and combination.
- **Category limit.** This limit was new in Round 2. Embedded domains failed only on it: 5 of 790 complex-subdomain URLs, where 3 were allowed. Four of the 5 were library proxies, which put a publisher's domain inside their own. Without this limit, the combination would gain +0.83 points of macro recall.
- **Repeated URLs.** The 544 shared GSA URLs count twice in category totals. Counting them once changes no pass or fail result. Pooled figures are not affected.
- **Subdomain patterns** at 30 points also failed the overall limit (+0.34) and two source limits. They flagged 61 `gsa_hosts` URLs on 27 domains. Only 11 looked like test or staging systems.
- **Round 1 combination on this data:** +2.27 macro recall, 54 added false positives, limits broken.
- **Ceiling:** all nine variants together at 30 points, ignoring every limit, gain +3.31 and add 6.57 points of FPR on `gsa_hosts`.
- **Cross-source check.** It was missing from the first run and was added afterward from the stored results. Leaving out any phishing source gave the same choices. Gains on the source left out were 0.00 to 0.10 points for subdomains and 0.09 to 0.47 for brands.
- `stage3_round2_checks.py` produces the follow-up figures. They did not change any selection.

### Hashes

| File | SHA-256 |
|---|---|
| `STAGE3_ROUND2.md` | `a4b4ddf50c87dbd8005a052014cc6922da8b12f8af53e7ecec4212d47ef8e062` |
| `stage3_collect.py` | `bc2dedf7350dddcb7a82143f74aa193f349fe81e7b7dbebbbabb4a6f211c1922` |
| `stage3_legit.py` | `c5ddca9cb4576918caaaab9def1ab95f211a5c0c03821b93f238577267e5d573` |
| `stage3_rules.py` | `cbbd82bccfd9a5f83cdbdbcbcbb1be3470c32d5aa528cd1bd314d4c6154c298d` |
| `stage3_run.py` | `f0219afe68dc647d9cfe8b79788c73e0e0114a7bb549ca85098187fe4cbc4e6d` |
| `stage3_round2.py` | `c910c989e24db2b81b725e94f70ab2740f47d0047cfc39c2662368a2a0cce2ba` |
| `stage3_round2_checks.py` | `4b65a6a5b6951d45cbf85adfe9a4db3968b5eac1efceb78310e9ab4041fb900e` |
| `new_legitimate.csv` | `fa4c956079431a9eb4ac670348522e7a13ed23239906b1aa883c9dbfb2dcaa27` |

Reproduce with `python stage3_round2.py --output <fresh folder>`. The raw lists are stored locally only.

## Stage 3 closure (December 4, 2026)

**No candidate met the acceptance criteria. The original R01–R10 detector is retained, and no experimental rule was added to it.** This does not show that the detector is optimal or that it cannot be improved. `docs/STAGE3_SUMMARY.md` summarizes the research.

**Exploratory, not validated.** Every Stage 3 figure in this log comes from development data. The validation partition was never scored, with either the baseline or any experimental rule. Its URLs and domain IDs were read only to keep them out of the new development data. The independent final test data was never collected.

**Decided after seeing Round 1 results, before Round 2 scoring:** the new legitimate sources, their categories and oversampling, the category limit, and the definition of "ready for validation".

**Decided after seeing Round 2 results:** the stricter login pattern, the cross-source check (required by the protocol but missing from the first run), the run without the category limit, the all-variants ceiling, the count of test and staging hostnames, and the recount without repeated URLs. All are descriptive. None changed a selection or the outcome.

**Line endings.** The recorded hashes are for files with LF endings. `.gitattributes` fixes these for Python files only, so a new Windows checkout may convert `STAGE3_PROTOCOL.md` and `STAGE3_ROUND2.md` to CRLF and change their hashes. The guard on the one-time validation run would then refuse to start until LF endings are restored.

## Correction after closure (December 4, 2026)

**During Stage 3:** no experiment scored the validation partition. The statements above describe that period and are unchanged.

**After Stage 3:** the separate CompPhish evaluation inadvertently scored 325 reserved URLs with the frozen detector, because they also appear in CompPhish:

- 80 URLs in the Stage 3 validation partition (26 phishing, 54 legitimate), 0.5% of its rows. Leave them out of any future validation run.
- 245 legitimate URLs in PhiUSIIL's unscored held-out data.

No experimental rule was run on them, and nothing was tuned. The comprehensive evaluation did not score them again.

**Before Stage 3:** all 6,000 PhiUSIIL URLs in the validation partition had already been scored in Phases 4B and 4D, when R09 and R10 were developed. They were held back from the Stage 3 experiments but are not unseen data.
