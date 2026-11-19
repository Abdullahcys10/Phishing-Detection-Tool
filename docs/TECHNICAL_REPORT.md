# Python-Based Phishing URL Detection Tool

**CYS 502 Network Security · Technical report draft · Final engine: Phase 4D**

## 1. Abstract

This project investigated how much evidence of phishing a reviewer can obtain from a URL before contacting its destination. A Python engine validates an HTTP(S) URL, evaluates ten explainable rules and returns a score, classification and reasons through a command-line interface or a local Streamlit dashboard. An initial eight-rule baseline detected only 3 of 400 phishing URLs on a held-out PhiUSIIL sample. Two later rules examined the registrable domain label and were selected using domain-grouped development data. In the final independent evaluation, Phase 4D detected 161 of 260 phishing URLs and flagged 2 of 1,000 legitimate URLs at a score of at least 30. Recall was 61.92%, precision 98.77%, F1 76.12% and accuracy 91.98%. Against Phase 4B on the same records, the gain was eight phishing detections in eight groups. No URL reached 60. All positive examples came from one OpenPhish snapshot published before the engine freeze. These findings support the selected engine as an explainable university prototype and leave its performance on newly emerging attacks unresolved. [Final evaluation record](../PHASE4E.md)

## 2. Introduction

A person deciding whether to follow a link sees a string containing a scheme, an authority and potentially a path and query. These components can provide different evidence. A brand name can appear in a subdomain controlled by someone else, while a legitimate account-management URL can naturally contain words such as “login.” An offline detector can identify these features before a destination is opened and show a reviewer exactly what affected the score.

Ma and colleagues studied lexical and host-based features for malicious URL classification [1]. Their work motivated examining URL structure in this project. The present study evaluates hand-specified rules using only URL text. Its performance estimates come from the experiments below.

## 3. Problem Statement and Objectives

The original problem was to produce an interpretable phishing-risk assessment without visiting a website, resolving its address or querying a reputation service. The engineering objectives were to validate user input, produce repeatable scores and explanations, and present the same result through both interfaces. The empirical objective was to recover more phishing URLs while monitoring false positives. A working tolerance of 1% observed FPR guided development screening. Independent cohorts were reserved for measurement after the relevant profiles were frozen. [Phase 4B protocol](../PHASE4B.md) · [Phase 4D protocol](../PHASE4D.md)

## 4. System Architecture and Tools

```mermaid
flowchart LR
    A[Streamlit form] --> F[Phase 4D analyze_url]
    B[Phase 4D CLI] --> F
    F --> P[Validate URL and extract features]
    P -->|invalid| E[Structured error with no score]
    P -->|valid| R[Evaluate R01 through R10]
    R --> S[Sum triggered weights and classify]
    S --> J[Shared result with explanations]
    J --> G[Dashboard display]
    J --> C[CLI JSON]
```

Python’s URL parsing and IP address utilities handle syntax and IP literals. The `idna` package normalizes internationalized hostnames. `tldextract` uses its bundled Public Suffix List, including private suffixes, with network retrieval disabled. The evaluation scripts compare versioned profiles on the same input records. pandas and scikit-learn support data processing and metrics, NumPy and SciPy support uncertainty estimates, and Matplotlib supplies the recorded figures. Separate collectors retrieved publisher archives. The scoring path operates on local strings. [Parser](../url_features.py) · [Phase 4D entry point](../detector_phase4d.py) · [Dashboard](../app.py)

## 5. Detection Methodology

For a valid URL, the score is the smaller of 100 and the sum of weights for triggered rules. Each rule contributes at most once. The bands are **Low Risk 0–29**, **Suspicious 30–59** and **High Risk 60–100**. At the primary operating point, a Suspicious or High Risk result counts as a positive prediction. The score is an ordinal heuristic measure. It has no calibrated probability interpretation.

| Rule | Points | Evidence used by the final implementation |
|---|---:|---|
| R01 HTTP | 5 | Scheme is HTTP. |
| R02 IP hostname | 25 | Host is a literal IPv4 or IPv6 address. |
| R03 URL length | 10 | Trimmed URL exceeds 120 characters. |
| R04 Keywords | 10 | A configured word appears as a hostname token, or at least two distinct configured words appear in the decoded path. |
| R05 Subdomain depth | 15 | More than three subdomain labels. |
| R06 URL characters | 25 | Authority contains user information, or the path/query contains one of the configured structural or escape anomalies. |
| R07 Brand impersonation | 20 | A configured brand is a whole hyphen-delimited domain token outside its reference domains. Includes specific reserved-suffix handling. |
| R08 Internationalization | 5 | Host uses Unicode or its Punycode representation. |
| R09 Domain structure | 30 | Registrable label is at least 16 characters with at least two hyphens, or mixes letters with at least four digits occupying at least 25% of the label. |
| R10 Domain sequences | 30 | Registrable label is entirely numeric with at least six digits, changes between adjacent letters and digits at least three times, or contains at least seven consecutive ASCII consonants excluding y. |

R09 and R10 examine the registrable label outside its public or private suffix. Both exclude Punycode labels, IP addresses and unresolved ownership boundaries. R09 takes precedence when the two overlap. This prevents a single label from accumulating 60 points from two correlated descriptions. Weak signals can occur in ordinary URLs, which makes the displayed reasons important to a reviewer. [Historical rules and scoring](../detector.py) · [Rule configuration](../config.py) · [R10 implementation](../detector_phase4d.py)

## 6. Implementation

The dashboard imports the final `detector_phase4d.analyze_url()`. Its CLI uses that same function and emits JSON. A valid result contains the parsed components, ordered query pairs, score, level, number of rules checked, and a list of triggered IDs, names, weights and explanations. A malformed authority, unsupported scheme or missing hostname produces an error, null score and null classification. The UI replaces the previous result, so an invalid submission cannot inherit its score. The Clear action resets both input and result.

The browser renders submitted URLs as literal text. Its local server binds to loopback, usage telemetry is disabled, and the dashboard explains that a Low Risk URL can still be unsafe. The historical eight-rule and nine-rule APIs remain accessible for paired evaluation. Frozen code and parser fingerprints allow an exact replay to detect implementation drift. [Usage, dependencies and entry points](../README.md) · [Interface tests](../tests/test_app.py)

Final verification combined automated tests, a live browser session and replay against archived predictions. All 172 tests passed in the working tree and again in a source-only copy using the same Python environment. In Chrome, the three risk bands matched the final API. Submitting an invalid URL after a valid one removed its score. Five resets cleared the visible input and the displayed result or error, including after an unsubmitted edit. Page traffic stayed on loopback. These checks establish interface behavior separately from classification performance on labeled data. [Phase 5 verification and replay evidence](PHASE5_VERIFICATION.md)

## 7. Experimental Methodology and Datasets

PhiUSIIL contains 235,795 records, including 100,945 phishing and 134,850 legitimate examples [2]. Only the original URL and class label entered this study. The preprocessing ledger recorded 425 consistent duplicates and no conflicting-label groups, leaving 235,370 unique records. Domain grouping used the offline registrable domain, or normalized hostname when appropriate. A deterministic seed-42 hash reserved approximately one fifth of groups for the outer test partition. A second group hash divided the development partition into discovery and validation. Rows sharing a group could not straddle those partitions. [Preprocessing](../dataset_utils.py) · [Split and quality counts](../PHASE4B.md)

| Study population | Phishing / legitimate scored | Role in the study |
|---|---:|---|
| Original Phase 4 test | 400 / 400 | Held-out portion of a balanced 4,000-record sample from PhiUSIIL. The remaining 3,200 were development examples. |
| PhiUSIIL discovery | 62,807 / 86,473 | Rule and weight selection. Five additional records failed URL validation. |
| PhiUSIIL grouped validation | 14,626 / 21,486 | Within-corpus profile comparison on 36,112 URLs in 31,453 groups. Phase 4B had previously reported aggregate performance on this partition. |
| Phase 4C external | 1,000 / 1,000 | Frozen baseline and Phase 4B comparison. PhishTank verified positives and MedlinePlus editorially selected health-resource links. |
| Phase 4E external primary | 260 / 1,000 | Frozen baseline, Phase 4B and Phase 4D comparison. OpenPhish positives and three legitimate sources. |
| Phase 4E challenge | 0 / 349 | Separate enriched legitimate sample across 299 additional groups for studying false positives. |

Phase 4C captured its sources on November 19, 2026 at about 06:45 UTC. The protocol required verified, online PhishTank entries with consistent timestamps. MedlinePlus records required an exact resource link with editorial evidence, including a named organization and category [3, 4]. Group screening excluded 24,924 PhishTank and 25,882 MedlinePlus records overlapping PhiUSIIL. Phase 4C sampled up to one URL per group in each round, producing 1,000 phishing groups and 332 legitimate groups. [Phase 4C source and selection audit](../PHASE4C.md)

Phase 4E acquired five publisher snapshots on the same date at approximately 11:01 UTC. It excluded groups present anywhere in PhiUSIIL or in either full Phase 4C source archive. Of 300 current OpenPhish feed URLs, 260 survived across 241 groups [5]. None of the 43,627 new PhishTank snapshot records had verification later than the previous acquisition cutoff. The legitimate sample included 598 JustDeleteMe account-deletion or help links, 383 explicit 2FA Directory service or documentation/recovery links, and 19 literal Firefox search destinations [6–8]. Evidence and group filters preceded deterministic sampling. Each selected legitimate URL represented a distinct group. No searches were synthesized and no listed URL was visited. The 349 challenge URLs were kept outside all primary estimates. [Phase 4E timestamps, eligibility criteria, licenses and exclusions](../PHASE4E.md)

Phishing is the metric-positive class although PhiUSIIL encodes it as 0. Recall is TP/(TP+FN), FPR is FP/(FP+TN), precision is TP/(TP+FP), F1 is 2TP/(2TP+FP+FN), and accuracy is (TP+TN) divided by the scored count. FNR is 1−recall when phishing examples are present. A zero denominator yields an undefined rate. Validation coverage divides scored by selected URLs. All primary validation and external comparison records were scoreable after eligibility screening.

## 8. Baseline Evaluation

At ≥30 the original engine flagged three phishing URLs and no legitimate URLs on the balanced 800-URL test. Its 100% precision was based on just three alarms. Accuracy was 50.38%, recall 0.75%, F1 1.49% and FNR 99.25%. Of 397 missed phishing URLs, 199 triggered no rule and 179 triggered only HTTP. At ≥60 it flagged nothing. The result identified the practical weakness of summing infrequent indicators when a phishing URL can have an ordinary appearance. [Baseline methodology and replay](../README.md#phase-4-dataset-evaluation)

![Baseline matrix at 30: 400 true negatives, zero false positives, 397 false negatives and three true positives.](figures/phase4-baseline-confusion.png)

*Figure 1. Original Phase 4 held-out sample. Rows are actual classes. The lower-left cell contains the missed phishing URLs.*

## 9. Detection Engine Improvements (R09 and R10)

Phase 4B compared domain length, hyphenation, digit patterns, entropy and combinations on discovery groups. An entropy threshold of 3.5 alone matched 5,913 legitimate discovery URLs. A broad combination of length, digits and hyphens reached 16.82% recall but exceeded the working FPR tolerance at 2.10%. R09’s selected union reached 13.06% recall at 0.73% FPR on discovery. Its 30-point weight let a qualifying domain reach the review threshold without relying on HTTP. [Phase 4B candidate results](../PHASE4B.md#candidate-evidence-and-selection)

Phase 4D investigated pattern evidence missed by R09. The selected R10 union added 2,641 discovery phishing detections and 43 false positives. Of those detections, 1,630 previously scored zero. A looser six-consonant-plus-digit variant appeared promising, but 764 of its 820 additional phishing matches shared one exact sequence. This suggested that related templates could survive domain-level grouping. The narrower rule was frozen before validation. All legitimate discovery URLs had HTTPS, an empty or root path and no query. This left insufficient control evidence for a standalone suspicious-path or query rule. [Phase 4D selection and sensitivity analysis](../PHASE4D.md#rule-selection)

## 10. Independent Evaluation Results

| External primary cohort and profile, ≥30 | TP | FP | TN | FN | Accuracy | Precision | Recall | F1 | FPR | FNR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 4C · baseline | 2 | 0 | 1,000 | 998 | 50.10% | 100.00% | 0.20% | 0.40% | 0.00% | 99.80% |
| 4C · Phase 4B | 304 | 6 | 994 | 696 | 64.90% | 98.06% | 30.40% | 46.41% | 0.60% | 69.60% |
| 4E · baseline | 1 | 0 | 1,000 | 259 | 79.44% | 100.00% | 0.38% | 0.77% | 0.00% | 99.62% |
| 4E · Phase 4B | 153 | 2 | 998 | 107 | 91.35% | 98.71% | 58.85% | 73.73% | 0.20% | 41.15% |
| **4E · Phase 4D** | **161** | **2** | **998** | **99** | **91.98%** | **98.77%** | **61.92%** | **76.12%** | **0.20%** | **38.08%** |

At ≥60 every evaluated profile in each external cohort flagged zero URLs. Accuracy was 50.00% in 4C and 79.37% in 4E because the two samples had different class proportions. Recall and F1 were zero, FNR was 100%, and precision was undefined. Primary coverage was 2,000/2,000 in 4C and 1,260/1,260 in 4E. [Phase 4C results](../PHASE4C.md#results) · [Phase 4E results](../PHASE4E.md#classification-and-coverage)

![Phase 4E matrices by profile at thresholds 30 and 60, with the Phase 4D panel showing 161 true positives, two false positives, 998 true negatives and 99 false negatives at 30.](figures/phase4e-confusion-matrices.png)

*Figure 2. All six panels use the same 1,260 external URLs. Compare profiles within a row, and thresholds within a column.*

## 11. Comparative Performance Analysis

| Grouped development validation, ≥30 | TP | FP | TN | FN | Accuracy | Precision | Recall | F1 | FPR | FNR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Baseline | 128 | 0 | 21,486 | 14,498 | 59.85% | 100.00% | 0.88% | 1.74% | 0.00% | 99.12% |
| Phase 4B | 2,043 | 140 | 21,346 | 12,583 | 64.77% | 93.59% | 13.97% | 24.31% | 0.65% | 86.03% |
| Phase 4D | 2,639 | 157 | 21,329 | 11,987 | 66.37% | 94.38% | 18.04% | 30.30% | 0.73% | 81.96% |

On grouped validation R10 recovered 596 phishing URLs across 517 groups, including 388 that previously scored zero, and added 17 false positives. The paired recall gain was 4.07 percentage points (approximate 95% domain-cluster interval 3.59–4.56). At ≥60 Phase 4B and 4D both detected only three phishing URLs with zero false positives. The baseline detected none. [Three-profile validation and error analysis](../PHASE4D.md#three-profile-comparison)

On Phase 4E, comparing the two profiles on identical URLs isolated R10’s effect. The recall gain was 3.08 percentage points (approximate 95% domain-group bootstrap interval 1.15–5.36, 5,000 paired draws). Three gains came from letter/digit transitions, three from consonant runs and two from entirely numeric labels. All were root-path URLs. No legitimate primary URL matched any R10 pattern. In the separate challenge set Phase 4B flagged 1/349 and Phase 4D flagged 2/349. R10’s additional false positive was a legitimate service with letter/digit transitions. [Paired and challenge results](../PHASE4E.md#where-r10-helped-and-failed)

The sizeable difference between 18.04% development recall and 61.92% external recall also appears for the frozen Phase 4B profile across cohorts. Comparing those percentages across datasets cannot isolate a rule effect. The phishing share was 50% in Phase 4C, approximately 40.5% in grouped validation and 20.6% in Phase 4E. Both source composition and prevalence affect the interpretation of headline accuracy and precision.

## 12. Strengths and Limitations

The tool provides a repeatable local decision and names the signal behind every point. Preserving historical profiles permits paired comparisons. Domain-group exclusion reduces direct reuse of near-identical records. Phase 5 verification exercised all ten rules, structured errors, score bands and dashboard behavior, and reproduced archived predictions from local inputs. [Verification record](PHASE5_VERIFICATION.md)

URL text alone leaves substantial uncertainty. Of the 99 Phase 4E phishing URLs missed at ≥30, 53 triggered nothing and 38 triggered only HTTP. Only 9/69 non-root phishing URLs were detected. The legitimate sample contained 858 non-root paths but only 38 queries and one redirect marker. The evaluator did not observe destination behavior. Two legitimate primary labels were entirely numeric, and neither met R10’s six-digit minimum. Evidence for false positives on legitimate long numeric or consonant-heavy domains remains sparse.

Each positive external sample came from one publisher, and prospective attack emergence was unmeasured. The 4E OpenPhish revision was published at 00:00:08 UTC on November 19, before that day’s Phase 4D freeze, although acquisition followed the freeze. Domain separation cannot remove related campaigns across distinct groups. Publisher labels can be mistaken, and group-aware sampling intervals exclude these systematic errors. The reported precision applies to the observed sample prevalence.

## 13. Conclusion and Future Work

Phase 4D is the final CYS 502 engine. It retained interpretable, offline analysis and improved detection over Phase 4B on both grouped development validation and the separate Phase 4E cohort at ≥30. The 99 external misses and the empty ≥60 alarm set limit its suitability as a standalone safety decision.

An experimental PhishTank lookup added zero phishing detections and zero false positives at the cutoff of 30 in both the 1,260-URL Phase 4F replay and the 4,332-record PhishVN gold/silver core in Phase 4G. The latter comparison supplied HTTPS where source records omitted the scheme. The project excluded the integration from the final application on the basis of those results. The measurements are specific to the tested cohorts and the frozen November 2026 feed. [Historical research evidence](../PHASE4F.md)

The most informative next study would freeze the current engine and collect prospectively over a prespecified window. Multiple phishing publishers, reviewed query-heavy workflows and independently documented long numeric or abbreviated legitimate domains would address concrete gaps. Reporting class-specific coverage, paired changes by source and estimates at a measured deployment prevalence would make the results more useful to an operational reviewer.

## 14. References

1. Ma, J., Saul, L. K., Savage, S., and Voelker, G. M. (2009). *Beyond Blacklists: Learning to Detect Malicious Web Sites from Suspicious URLs*. ACM SIGKDD. [Author-hosted paper](https://cseweb.ucsd.edu/~jtma/papers/beyondbl-kdd2009.pdf)
2. Prasad, A., and Chandra, S. (2024). *PhiUSIIL Phishing URL (Website)*. UCI Machine Learning Repository. CC BY 4.0. [Dataset and citation](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset)
3. PhishTank. Developer documentation for the verified online feed. [Field definitions](https://phishtank.org/developer_info.php) · [Terms](https://phishtank.org/terms.php)
4. U.S. National Library of Medicine. MedlinePlus health topic records and resource-selection policy. [XML data](https://medlineplus.gov/xml.html) · [Editorial selection](https://medlineplus.gov/about/using/criteria/)
5. OpenPhish. Community Feed, publisher vetting and academic-use conditions. [Feed](https://openphish.com/phishing_feeds.html) · [Knowledge base](https://openphish.com/kb.html) · [Terms](https://openphish.com/terms.html)
6. JustDeleteMe contributors. Service-specific deletion and help-link criteria. [Contribution guidelines](https://github.com/jdm-contrib/jdm/blob/master/CONTRIBUTING.md)
7. 2factorauth. Data sourced from 2FA Directory. [API documentation and attribution](https://2fa.directory/api/)
8. Mozilla. Firefox search-engine configuration. [Firefox Source Docs](https://firefox-source-docs.mozilla.org/toolkit/search/SearchEngineConfiguration.html)
9. CYS 502 project records. Frozen implementations, candidate experiments, corpus provenance, paired analyses and reproduction commands. [Phase 4B](../PHASE4B.md) · [Phase 4C](../PHASE4C.md) · [Phase 4D](../PHASE4D.md) · [Phase 4E](../PHASE4E.md)
