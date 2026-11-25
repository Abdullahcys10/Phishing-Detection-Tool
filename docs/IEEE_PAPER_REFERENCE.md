# Final IEEE paper reference package

**CYS 502 Phishing URL Detection Tool ? Final standalone Phase 4D (R01?R10)**
**Verified repository reference, November 24, 2026.** This package consolidates existing source and documentation with the new Phase 4H measurements. It is a reference for writing the paper, not a claim that dataset labels establish current website safety. No detector, GUI, source dataset, or historical evaluation artifact was changed. No training, tuning, URL visits, commit, or push occurred.

## 1. Final architecture and component responsibilities

Both user interfaces call the same public function: `detector_phase4d.analyze_url(url)` with default settings. The processing sequence is URL text ? validation and parsing ? ten rule checks ? sum and cap ? risk classification and explanations ? interface rendering. Dataset labels and precomputed dataset features never enter scoring.

| Component | Verified responsibility |
|---|---|
| [app.py](../app.py) | Streamlit form, Analyze/Clear actions, score and classification display, triggered rule explanations, parsed URL details, and session reset. Imports the final Phase 4D API directly. Displays ?Phase 4D ? Final engine ? Offline analysis?. |
| [detector_phase4d.py](../detector_phase4d.py) | Canonical production `analyze_url()` and CLI; combines the shared R01?R09 checks with R10 using default `SequenceSettings`. |
| [detector.py](../detector.py) | Shared rule functions R01?R09, structured result types, score summation/capping, and classification function used by the final engine. |
| [url_features.py](../url_features.py) | Input validation, HTTP(S) parsing, IDNA hostname normalization, IP recognition, suffix-based registrable-domain extraction, ordered query pairs, and immutable URL features. |
| [config.py](../config.py) | R01?R09 weights, keyword/brand reference sets, structural limits, score cap, and 30/60 classification thresholds. R10 defaults live in `detector_phase4d.py`. |
| [dataset_utils.py](../dataset_utils.py) | PhiUSIIL label/URL loading, quality ledger, deduplication, domain/hostname grouping, deterministic partitioning, and original sample reconstruction. It is outside the live scoring path. |
| [Phase 4H reproduction script](../results/evaluation/phase4h/reproduce.py) | Reads the exact saved cohorts, verifies provenance and split identity, calls the final engine, applies the same metrics to all cohorts, exports predictions/tables/figures, and verifies protected input hashes. |
| [requirements.txt](../requirements.txt), [.streamlit/config.toml](../.streamlit/config.toml) | Pinned environment and local dashboard configuration. Server binds to loopback and Streamlit usage statistics are disabled. |
| [tests/](../tests/) | Synthetic-fixture regression checks for parsing, rules, scoring, CLI, GUI, dataset preparation, and evaluation definitions. |

The parser constructs `tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, fallback_to_snapshot=True, include_psl_private_domains=True)`. It uses the bundled Public Suffix List, including private suffixes, without downloading or caching suffix data. Scoring performs no destination requests, DNS resolution, redirect following, page inspection, or external reputation queries.

Accepted input requires an explicit HTTP(S) scheme and a valid hostname. Surrounding ASCII spaces are trimmed; remaining whitespace/control characters, malformed hostnames/ports, ambiguous authority backslashes, unsupported schemes, legacy numeric IP spellings, and scoped IPv6 addresses are rejected. Hostnames are normalized separately; URL text, path and query are not globally lowercased or rewritten. URL length includes query and fragment after trimming. Query pairs preserve order, duplicates and blank values. Invalid input returns an error with null score/classification and zero rules checked; the CLI exits 2. Valid inputs at every risk band exit 0.

The JSON-compatible result includes URL, scheme, hostname, registered domain, subdomain, TLD, path, query, query parameters, length, score, risk level, triggered rules, rules checked and error. Each triggered rule carries `rule_id`, `name`, `weight` and `explanation`. The GUI renders submitted URLs and decoded query values as literal text. Invalid submission replaces an earlier result; Clear resets the input and result/error.

## 2. Complete final R01?R10 rules

The following are implementation conditions, not claims that each pattern independently proves phishing. Each rule contributes its weight at most once, even if several of its internal conditions match.

| ID | Engine rule name | Points | Exact triggering condition under default settings |
|---|---|---:|---|
| R01 | HTTP Usage | 5 | Parsed scheme equals `http`. |
| R02 | IP-Based Hostname | 25 | Hostname is a valid literal IPv4 address or bracketed IPv6 address. |
| R03 | Unusual URL Length | 10 | URL length after trimming surrounding ASCII spaces is **greater than 120 characters**. |
| R04 | Suspicious Keywords | 10 | At least one configured whole word occurs in the subdomain/registrable-label hostname text, excluding Punycode labels; **or at least two distinct configured words** occur in the once-percent-decoded path. Matching is case-folded. The suffix and query are excluded from this rule. |
| R05 | Excessive Subdomains | 15 | More than three subdomain labels, meaning at least four. For an unrecognized suffix, the parser uses the final hostname label as the suffix for the lexical fallback. |
| R06 | Suspicious URL Characters | 25 | Any of: authority has an `@` user-information separator; path contains a literal backslash; path matches the case-insensitive encoded separator/control pattern below; or path/query has `%` not followed by two hexadecimal digits. A well-formed encoded character in a query alone does not satisfy the encoded-path condition. |
| R07 | Possible Brand Impersonation | 20 | A configured brand is an entire hyphen-delimited token of the registrable label and the registered domain is outside that brand's reference set. Also checks the label before a recognized reserved suffix. Punycode registrable labels are excluded; arbitrary path, query and subdomain brand appearances do not satisfy this rule. |
| R08 | Internationalized Domain | 5 | Original hostname contains non-ASCII text, or a normalized hostname label begins with `xn--`. |
| R09 | Unusual Domain Label Structure | 30 | A recognized registered-domain label, excluding Punycode, satisfies either: **length ?16 and at least two hyphens**; or **at least four digits, digits occupy ?25% of label positions, and at least one letter is present**. Both conditions together still add only 30 points. |
| R10 | Unusual Domain Label Sequences | 30 | A recognized ASCII registered-domain label, excluding Punycode, is entirely numeric with **at least six digits**; or has **at least three adjacent letter/digit transitions**; or contains **at least seven consecutive ASCII consonants excluding y**. The rule contributes nothing when R09 already triggers on that label. |

R04's configured vocabulary is exactly `verify`, `account`, `password`, `login`, and `update`. Whole-word tokenization uses Python's `[^\W_]+` regular expression: underscores and punctuation separate words; concatenated strings are not automatically decomposed. Path decoding uses `urllib.parse.unquote()`, not query parsing.

R06's exact case-insensitive encoded-path expression is:

```text
%(?:25)?(?:2f|5c|0[0-9a-f]|1[0-9a-f]|7f)
```

It covers encoded slash/backslash and ASCII controls `%00`?`%1F`/`%7F`, including the corresponding `%25...` forms. Its malformed-percent expression is `%(?![0-9a-f]{2})`, also case-insensitive, applied to path and query. These are the implemented finite patterns, not a complete URL-obfuscation detector.

R07's reference map is exactly `apple ? apple.com`, `google ? google.com`, `microsoft ? microsoft.com`, and `paypal ? paypal.com`. Recognized reserved suffixes are `example`, `test`, `invalid`, and `localhost`. A legitimate brand-related domain outside this small map can trigger the rule.

R09 and R10 operate on the registrable label outside the public/private suffix, rather than subdomains, paths, or queries. IPs and unresolved registrable-domain boundaries cannot trigger them. R10 letter/digit transitions are between adjacent `[a-z]` and `[0-9]` characters in either direction; hyphens interrupt adjacency. Its consonant set is `bcdfghjklmnpqrstvwxz`. Default `SequenceSettings` is `numeric_length=6`, `letter_digit_transitions=3`, `consonant_run=7`, `weight=30`. R09-before-R10 precedence prevents double counting two correlated descriptions of the same label.

Source authority: the four scoring/parser/configuration modules above and [README rule documentation](../README.md#detection-rules). No rule or default was changed for Phase 4H.

## 3. Score, classification and evaluation decisions

For a valid input, the score is `min(100, sum(weight of each triggered rule))`, with R10 suppressed if R09 triggers. It is an uncalibrated heuristic index, not a probability or percentage likelihood of phishing.

| Score | Displayed classification | Primary decision at 30 | Secondary decision at 60 |
|---|---|---|---|
| 0?29 | Low Risk | Unflagged | Unflagged |
| 30?59 | Suspicious | Flagged | Unflagged |
| 60?100 | High Risk | Flagged | Flagged |
| Invalid input | Error; no classification | Excluded from scored metrics; counted against coverage | Same handling |

Phishing is the metric-positive class. TP/FN count flagged/unflagged actual phishing; FP/TN count flagged/unflagged actual legitimate records. Accuracy is `(TP+TN)/N`; precision `TP/(TP+FP)`; recall `TP/(TP+FN)`; F1 `2TP/(2TP+FP+FN)`; FPR `FP/(FP+TN)`; FNR `FN/(FN+TP)`. N is successfully scored records, and coverage is scored/selected. A zero denominator is undefined. With actual positives but zero alerts, recall and F1 are zero while precision is undefined. CSV rates are fractions; paper tables display percentages rounded to two decimals.

## 4. Runtime, dependencies and execution

The verified local environment is **CPython 3.14.7 on Windows**. All **48 active dependency pins** in [requirements.txt](../requirements.txt) matched the installed packages. `python -m pip check` returned **No broken requirements found.** This verifies the existing environment; a fresh dependency installation was not performed during Phase 4H.

| Role | Verified installed dependencies |
|---|---|
| URL hostname processing | `idna==3.20`, `tldextract==5.4.0` |
| Dashboard and GUI test API | `streamlit==1.67.0` |
| Evaluation data and metrics | `pandas==3.1.1`, `numpy==2.5.5`, `scikit-learn==1.9.1` |
| Evaluation figures | `matplotlib==3.11.2` |
| Statistical/research support | `scipy==1.18.1`, `pyarrow==26.0.1` |
| Regression tests | `pytest==9.2.0` |

The requirements file is the complete canonical list, including transitive/runtime packages; [manifest.json](../results/evaluation/phase4h/manifest.json) records every installed pin used for this run. No training dependency is invoked to fit a model.

Commands from the repository root in PowerShell:

```powershell
# Install the existing pinned dependency definition when preparing a new environment.
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
# Launch the existing local dashboard.
.\.venv\Scripts\python.exe -m streamlit run app.py
# Score an illustrative string offline with the final CLI.
.\.venv\Scripts\python.exe detector_phase4d.py "https://example.org/"
# Verify the existing repository and new evaluation logic.
.\.venv\Scripts\python.exe -B -m pytest -q -p no:cacheprovider tests
.\.venv\Scripts\python.exe -B -m pytest -q -p no:cacheprovider results\evaluation\phase4h\test_reproduce.py
# Reproduce Phase 4H into a fresh local output directory.
.\.venv\Scripts\python.exe -B results\evaluation\phase4h\reproduce.py --output results\evaluation\phase4h\replay
```

The dashboard typically serves loopback port 8501. Entering a URL into its form analyzes text only. The PhishVN scheme-supply step below belongs to the evaluation pipeline; the dashboard still requires explicit HTTP(S) input.

## 5. Dataset provenance, sample identity and preprocessing

| Cohort | Source and evidence | Frozen analyzed sample | Original label mapping |
|---|---|---|---|
| PhiUSIIL original held-out | Arvind Prasad and Shalini Chandra (2024), UCI PhiUSIIL Phishing URL (Website), CC BY 4.0, as cited in the repository. The source also informed rule development. | **800:** 400 phishing / 400 legitimate; original seed-42 test sample, 686 groups. | Integer `0 = phishing`, `1 = legitimate`. |
| Phase 4C | November 19, 2026 archived PhishTank verified/online records and MedlinePlus editorially selected health-resource URLs. Original snapshot evidence and source exclusions retained. | **2,000:** 1,000 phishing / 1,000 legitimate; 1,000 phishing groups and 332 legitimate groups. | Saved cohort `0 = phishing`, `1 = legitimate`. |
| Phase 4E primary | Archived OpenPhish positives and independently curated service/search destinations: 598 JustDeleteMe, 383 explicit 2FA Directory links, 19 Firefox search destinations. | **1,260:** 260 phishing / 1,000 legitimate; 241 phishing groups and 1,000 legitimate groups. | Saved cohort `0 = phishing`, `1 = legitimate`. |
| PhishVN 2026 core | Thai Nguyen Vu, UTC2, PhishVN v3.1.0, DOI `10.17632/b97hxbxtpd.4`, CC BY 4.0, as recorded in the local datasheet. NCSC/Tin Nhiem Mang positives; trusted registries and Tranco negatives. | **4,332:** 487 phishing / 3,845 benign; official test gold/silver only, 482 phishing groups and 1,474 legitimate groups. | Strings `phishing = positive`, `benign = legitimate`; converted internally to 0/1 respectively. |

**PhiUSIIL:** the original CSV has 235,795 records: 100,945 phishing and 134,850 legitimate. Existing preprocessing removed 425 consistent duplicate URL records, with zero missing/unsupported labels or conflicting-label URL groups, leaving 235,370 unique eligible records. It checks URLs after surrounding ASCII-space trimming and retains source ordinals. The five hostname-validation failures in the full corpus are outside this selected test sample. Domain/hostname groups, including private suffixes, determine the original seed-42 outer partition. Phase 4H verified the exact archived 4,000 sampled record identities and labels before retaining its original 800 test records; it did not score all outer-test URLs or draw replacements. All selected records validate.

**Phase 4C:** the exact saved `selected.csv` was reused, with sample hash, ledger membership, labels/groups and original snapshot hashes checked. Original preparation screened source evidence, conflicts, conservative resource duplicates, unscreenable hosts, and groups present anywhere in PhiUSIIL, then used fixed hash ranking with group rounds. This original cohort was not rebuilt from current feeds. The original and replay selections/predictions have identical bytes. Phase 4H supplies fresh final-engine scores on those unchanged strings; all 2,000 validate.

**Phase 4E:** only `cohort == primary` was retained from the saved sample. The separate 349-row legitimate challenge is excluded from both confusion matrices. Original preparation screened source evidence, resource duplicates/conflicts, and groups from full PhiUSIIL and both full Phase 4C source archives. Sample and source hashes were verified. The two saved runs have identical sample/prediction bytes, and every fresh final-engine primary score, band and rule sequence reproduces the archive. All 1,260 validate. The positive publisher snapshot was published at 00:00:08 UTC on November 19, before the final engine freeze at 10:53:08 UTC; acquisition after freezing does not establish attacks first seen after freezing.

**PhishVN official test recovery:** the file named `url_test.csv` actually contains 36,909 training rows. The previously verified complete record table is stored locally as `vn_compphish.csv`; its actual schema, rather than its filename, determines interpretation. Filtering that file to `split == test` yields 8,941 rows. Exporting all 29 columns in the original order with LF line endings, in memory, exactly reproduces the recorded official publisher test checksum. All 8,941 IDs, evaluation fields, dispositions and tier assignments also match the saved test ledger. Official split identity is therefore supported by the prior publisher verification, current file hashes, exact publisher-test serialization hash and ledger parity, without downloading anything.

The official PhishVN test has 5,096 phishing and 3,845 benign records. The primary cohort retains **487 gold/silver phishing and all 3,845 gold/silver benign**, excluding **4,609 bronze phishing**. It has zero missing required URL/label/source/tier/ID fields, duplicate URLs, or conflicting URL-label groups under the established QA policy. Its primary sources are:

| Source | Tier | Actual class | Primary records |
|---|---|---|---:|
| tinnhiemmang | gold | Phishing | 69 |
| tinnhiemmang | silver | Phishing | 418 |
| tinnhiem_org | gold | Benign | 358 |
| tinnhiem_web | gold | Benign | 2,246 |
| tranco | silver | Benign | 888 |
| tranco_vn | silver | Benign | 353 |

**Preserved PhishVN HTTPS policy:** strip surrounding ASCII spaces; preserve an existing scheme except for a bare hostname:port; prefix `https:` to scheme-relative `//` input; otherwise prefix `https://`. Path, query, fragment, case and trailing slash are preserved. Do not substitute the separately stored HTTP-based `url_norm`. The policy supplies schemes for all 487 phishing and 3,487 benign inputs; 358 benign inputs already have a scheme. Every resulting input string matches the previous saved standalone evaluation. All 4,332 normalized inputs validate. Literal dashboard-style inputs accept **0/487 phishing and 358/3,845 benign**, so literal phishing recall is undefined. Normalized recall is conditional on the HTTPS assumption, which does not establish the original transport protocol.

The PhishVN datasheet notes that source-positive labels can denote broader anti-fraud abuse, while bronze records are outside its primary benchmark. No new label adjudication was performed. Registry, popularity, editorial and feed evidence do not have identical meanings or noise rates. Full original exclusions, source dates and provenance hashes are retained in [Phase 4H methodology](../results/evaluation/phase4h/methodology.md) and its manifest.

## 6. Final Phase 4D comparison across all four cohorts

All **8,392 selected records** were scored with the unchanged ten-rule engine. Coverage is **100% in every cohort** under its stated input policy. The four datasets are reported separately and are not pooled into a single headline metric.

### Main comparison: primary cutoff ?30

| Cohort | N | Phishing | Legitimate | TP | TN | FP | FN | Accuracy | Precision | Recall | F1 | FPR | FNR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| PhiUSIIL held-out | 800 | 400 | 400 | 66 | 394 | 6 | 334 | 57.50% | 91.67% | 16.50% | 27.97% | 1.50% | 83.50% |
| Phase 4C | 2000 | 1000 | 1000 | 344 | 993 | 7 | 656 | 66.85% | 98.01% | 34.40% | 50.93% | 0.70% | 65.60% |
| Phase 4E | 1260 | 260 | 1000 | 161 | 998 | 2 | 99 | 91.98% | 98.77% | 61.92% | 76.12% | 0.20% | 38.08% |
| PhishVN 2026 core | 4332 | 487 | 3845 | 71 | 3825 | 20 | 416 | 89.94% | 78.02% | 14.58% | 24.57% | 0.52% | 85.42% |

### Secondary comparison: cutoff ?60

| Cohort | N | Phishing | Legitimate | TP | TN | FP | FN | Accuracy | Precision | Recall | F1 | FPR | FNR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| PhiUSIIL held-out | 800 | 400 | 400 | 0 | 400 | 0 | 400 | 50.00% | undefined | 0.00% | 0.00% | 0.00% | 100.00% |
| Phase 4C | 2000 | 1000 | 1000 | 0 | 1000 | 0 | 1000 | 50.00% | undefined | 0.00% | 0.00% | 0.00% | 100.00% |
| Phase 4E | 1260 | 260 | 1000 | 0 | 1000 | 0 | 260 | 79.37% | undefined | 0.00% | 0.00% | 0.00% | 100.00% |
| PhishVN 2026 core | 4332 | 487 | 3845 | 0 | 3845 | 0 | 487 | 88.76% | undefined | 0.00% | 0.00% | 0.00% | 100.00% |

At 60, all four cohorts produce no alerts: precision is undefined and every phishing example is missed. The accuracy values at this cutoff equal the legitimate-class prevalences. This observation concerns these exact cohorts and does not imply that the engine cannot produce High Risk on other inputs.

The [600-dpi recall figure](../results/evaluation/phase4h/recall_comparison.png) presents primary recall with TP/positive denominators. The [600-dpi confusion-matrix figure](../results/evaluation/phase4h/confusion_matrices.png) includes both cutoffs, counts, actual-class percentages and a common color scale. The full [comparison CSV](../results/evaluation/phase4h/comparison.csv) preserves unrounded rate fractions; [record-level predictions](../results/evaluation/phase4h/predictions.csv) retain source IDs, original and evaluated URL strings, labels, validation results, scores, rules and exact explanations.

**IEEE-ready interpretation:** At the prespecified 30-point cutoff, final Phase 4D recall ranged from 14.58% on the PhishVN core to 61.92% on Phase 4E, while false-positive rates ranged from 0.20% to 1.50%. The detector offers deterministic, explainable offline screening, but substantial false negatives remain in every cohort. The observed cross-dataset differences are compatible with different URL structures, source-label policies, class balances and development overlap; this experiment does not isolate their causal contributions. Raising the decision cutoff to 60 eliminated all alerts and all phishing coverage on these cohorts. The results support an auditable academic prototype rather than a general assurance of URL safety.

## 7. Automated tests and GUI verification

Phase 4H reran the unchanged repository regression suite: **172 passed**, no failures/errors/skips, in **9.78 seconds** reported by pytest. This includes **21 Streamlit AppTest cases** checking startup, final-engine parity, risk-band rendering, details, literal text handling, invalid-result replacement and repeated Clear/submission behavior. A GUI case explicitly blocks external DNS/connection operations and checks that a valid 60-point result can be replaced by an invalid-input error with no outbound attempts.

The new Phase 4H synthetic-fixture suite passed **12 tests**, covering the preserved scheme policy, exact-label/conflict/duplicate QA, bronze exclusion from the primary selection, inclusive cutoffs, positive-class mapping, validation denominators, undefined precision, offline guard restoration, and final API explanations/error schema. These tests do not depend on the large raw CSV. Their execution record, commands and code hashes are in [verification.json](../results/evaluation/phase4h/verification.json). Test pass counts verify implementation behavior, not classification accuracy.

The final engine, shared code, parser dependencies and suffix snapshot passed the repository's existing freeze checks. Fresh Phase 4E outputs match **1,260/1,260** primary saved predictions, and fresh normalized PhishVN standalone outputs match **4,332/4,332** saved core predictions. The original 4,000-record PhiUSIIL sample identity was reconstructed exactly. Before/after SHA-256 checks protect **160 pre-existing files**, including all local source datasets and historical evaluation artifacts. Evaluation recorded **zero network attempts** while DNS/connection entry points were blocked.

A live browser session was **not repeated in Phase 4H**. The repository's [Phase 5 verification record](PHASE5_VERIFICATION.md), dated November 19, 2026, documents prior headless-Chrome checks of all three risk bands, invalid-result replacement, five Clear scenarios and loopback-only page traffic. This is dated historical GUI evidence, distinct from the newly rerun AppTest checks.

## 8. Strengths, limitations and reproducibility

**Strengths:** one shared API across GUI and CLI; explicit, countable rule contributions; fixed defaults and thresholds; no destination interaction; structured handling of invalid input; preserved source records and labels; reproducible grouped splits and checksummed frozen cohorts. Exact explanations allow a reviewer to inspect why a score was assigned.

**False positives:** at 30, PhiUSIIL's six false positives trigger R09; Phase 4C has six R09 and one R10 false positive; Phase 4E has two R09 false positives; PhishVN has nine R09 and eleven R10 false positives. Numeric or unusual legitimate naming conventions can satisfy those conditions. PhiUSIIL's measured **1.50% FPR** means a sub-1% rate is not supported across all four cohorts. Phase 4C's seven alerts occupy three legitimate groups, so seven URL errors are not seven independent domain errors.

**False negatives:** the cohorts miss 334, 656, 99 and 416 phishing records, respectively. Among those misses, 157, 553, 53 and 416 trigger no rule; another 160, 45, 38 and zero trigger HTTP alone. In particular, all 416 missed PhishVN positives score zero under the HTTPS input policy. The engine sees only URL text and cannot observe malicious content behind an ordinary-looking URL. Lowering a positive cutoff cannot recover score-zero cases; this evaluation made no such adjustment.

**Independence and overlap:** PhiUSIIL is the development source, even though its selected test groups are disjoint from the original development groups. Phase 4C is a retrospective application of the final engine to an earlier frozen cohort. Phase 4E's source revision predates freezing. PhishVN has **184 core records in 80 groups shared with the full PhiUSIIL corpus**, including **75 core records in 62 development groups** and **one exact input URL shared with development**. Its selected records also share three groups with Phase 4C and fifteen with Phase 4E primary. The four comparison cohorts have no exact input URL overlaps with each other, but this does not remove development-source overlap or campaign dependence. No overlapping record was removed to make results more favorable. The original narrower PhishVN overlap audit concerned selected validation archives; the new full-corpus audit has a different, explicitly larger scope.

**Comparability:** PhishVN's main result depends on supplying HTTPS; its literal positive-input coverage is zero. PhiUSIIL legitimate records are all HTTPS root URLs, whereas many external legitimate records have non-root paths. Source-specific labels, class prevalence, country/language emphasis, repeated domain groups, prior visibility of historical evaluations and pre-freeze publisher snapshots limit generalization. Precision and accuracy cannot be transferred to a different prevalence. The tables are descriptive; no between-dataset significance, population confidence interval, prospective detection, or uniform deployment accuracy claim is made.

**Exact reproduction:** preserve the original datasets, archived selected samples/predictions, source snapshots and sidecars, pinned dependencies, bundled suffix bytes, and seeds. The Phase 4H script verifies expected cohort counts and checksums before scoring, and refuses to overwrite an existing comparison. Replaying into a fresh subdirectory must reproduce `comparison.csv` and `predictions.csv` byte for byte. The manifest records all protected input hashes, the final engine fingerprint, environment, code hashes, policy evidence, error combinations, format counts and overlaps. No current feed replaces any frozen cohort. Results and raw URLs remain in the existing Git-ignored evaluation directory; this reference document and all outputs were saved locally without a commit or push.

## Repository evidence and source references

These references were consolidated from the retained repository; external source pages were not fetched for this work.

1. [Final engine](../detector_phase4d.py), [shared checks](../detector.py), [configuration](../config.py), and [parser](../url_features.py): authority for exact rules, scores and validation.
2. [Dashboard](../app.py), [README](../README.md), [requirements](../requirements.txt), and [GUI tests](../tests/test_app.py): architecture, execution and interface behavior.
3. [Phase 4D methodology](../PHASE4D.md): development-source use, fixed settings, correlated-rule precedence and limitations.
4. [Phase 4C provenance](../PHASE4C.md) and [Phase 4E provenance](../PHASE4E.md): original cohorts, source evidence, licensing statements, sampling, exclusions and timestamps. Their older profile comparisons are not substituted for the final-only Phase 4H measurements.
5. [PhishVN data dictionary](../datasets/raw/data_sources.md) and [PhishVN datasheet](../datasets/raw/schema.md): publisher attribution, DOI, label semantics, tiers and official split policy. Recorded publisher reference: [PhishVN v3.1.0](https://doi.org/10.17632/b97hxbxtpd.4).
6. Repository-recorded PhiUSIIL citation: Prasad, A. and Chandra, S. (2024), *PhiUSIIL Phishing URL (Website)*, UCI Machine Learning Repository, CC BY 4.0. [UCI dataset record](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset).
7. [Phase 4H report](../results/evaluation/phase4h/report.md), [methodology](../results/evaluation/phase4h/methodology.md), [manifest](../results/evaluation/phase4h/manifest.json), and [verification](../results/evaluation/phase4h/verification.json): authority for the final four-cohort measurements and current test results.
