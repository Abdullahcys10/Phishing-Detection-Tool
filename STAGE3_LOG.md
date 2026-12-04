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
