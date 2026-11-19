# Phase 4E final independent evaluation

At score ≥30, Phase 4D found **161 of 260 phishing URLs**, compared with **153** for Phase 4B. Both flagged **2 of 1,000 legitimate URLs**. The eight additional detections were in eight distinct domain groups. A separate challenge sample of 349 legitimate URLs produced one additional R10 false positive. I recommend Phase 4D as the final **university project prototype**. A deployment decision needs a larger, prospective, multi-source phishing cohort and stronger controls for legitimate domain names matching R10.

The primary corpus is independent by source acquisition and domain group. Its phishing feed was collected after the model freeze, but its publisher revision predates the freeze. There were **zero qualifying phishing records with documented post-freeze verification or publication** in these snapshots. The measurements establish a cross-source replication. Performance on attacks first observed after the freeze remains open. [Generated report](results/evaluation/phase4e/1dd0093af91afc86/report.md) · [Confusion matrices](results/evaluation/phase4e/1dd0093af91afc86/confusion_matrices.png) · [Operating-point chart](results/evaluation/phase4e/1dd0093af91afc86/operating_points.png)

## Dataset quality and provenance

On **2026-11-19**, the collector retrieved five publisher snapshots between **11:01:17 and 11:01:23 UTC**. Network access was confined to publisher data and repository metadata. The evaluator processed the original URL strings offline. Neither the URL strings nor their destinations were submitted to a reputation service.

| Publisher | Retrieved UTC | Publisher evidence and scope | Input records | Primary selected |
|---|---|---|---:|---:|
| PhishTank | 11:01:17 | Community-verified, online records, with ordered submission/verification timestamps. The archive was updated at 10:22 UTC on Nov 19. Every verification preceded the Nov 19 06:44:56 UTC Phase 4C acquisition cutoff. | 43,627 | 0 |
| OpenPhish | 11:01:19 | Current Community Feed. Publisher-vetted automated phishing determinations. Revision `c75264a2c95f` published Nov 19 at 00:00:08 UTC. Individual verification/first-seen times and analyst votes are absent from this feed. | 300 | 260 |
| JustDeleteMe | 11:01:20 | Curated service-specific deletion or help links. Accepted explicit URLs, including published localized links, with a supported deletion status and a host belonging to a domain listed for that named service. Revision `a080d8f3629f`, Nov 16. | 2,875 | 598 |
| 2FA Directory | 11:01:22 | Named service with listed 2FA support. Only explicit service, documentation and recovery links whose host matches a listed service domain qualify. The evaluator never constructs a homepage from a bare domain. Revision `9b39477ccf25`, Oct 24. | 2,388 | 383 |
| Mozilla Firefox | 11:01:22 | Mozilla-designated GET search destinations from its production search configuration, last modified Oct 19. Uses each literal base URL. No query values or user searches were synthesized. | 155 | 19 |

These negative labels are independent editorial or vendor evidence of a particular URL’s legitimate purpose at the snapshot. They cannot attest that the destination stayed uncompromised. Likewise, OpenPhish can have label errors. All positive examples in this sample come from one publisher. The phishing target of approximately 1,000 could not be met from the qualifying current snapshots.

PhishTank use is subject to the Cisco terms it links. OpenPhish permits qualifying academic research and restricts redistribution and commercial use. Raw records and record-level derivatives are retained locally. [PhishTank feed definition](https://phishtank.org/developer_info.php) · [PhishTank terms](https://phishtank.org/terms.php) · [OpenPhish feed](https://openphish.com/phishing_feeds.html) · [OpenPhish vetting](https://openphish.com/kb.html) · [OpenPhish terms](https://openphish.com/terms.html)

JustDeleteMe is MIT licensed. Data sourced from 2FA Directory by 2factorauth, whose data API specifies MIT attribution. Mozilla supplies its configuration as a Firefox component. The evaluation reports aggregate results and makes no claim to rights in third-party search integrations. [JustDeleteMe contribution and URL criteria](https://github.com/jdm-contrib/jdm/blob/master/CONTRIBUTING.md) · [JustDeleteMe license](https://github.com/jdm-contrib/jdm/blob/master/LICENSE) · [2FA Directory attribution and API](https://2fa.directory/api/) · [Firefox configuration](https://firefox-source-docs.mozilla.org/toolkit/search/SearchEngineConfiguration.html) · [Mozilla website terms](https://www.mozilla.org/en-US/about/legal/terms/mozilla/)

## Exclusions and sampling

1. Verified the archived Phase 4D detector SHA-256 `2da1c0279f8e9ee1abd8d623b4b19cce708feba5c7cf308721355e8b5c297443`, R10 settings (6 numeric characters, 3 transitions, 7 consonants, 30 points), historical profiles, IDNA and suffix snapshot. Both thresholds were fixed at 30 and 60. No detector, configuration or GUI files were edited during this evaluation.
2. Applied source eligibility and temporal checks, quarantined cross-class URL conflicts and deduplicated normalized resource identities. The Phase 4C identity preserves scheme, authority, path and query while ignoring fragments for matching. Scoring uses the original string.
3. Excluded domain groups across **the full PhiUSIIL corpus and both complete Phase 4C source archives**, including Phase 4C records outside its scored sample. Used the same private-suffix/registered-domain boundary, normalized hostname fallback and recoverable authority handling. The prior screens held 197,709 PhiUSIIL group keys and 13,681 screenable external groups. No selected group intersected either reference.
4. Used the documented Phase 4C deterministic hash ranking within each true class, taking one URL per group before drawing additional URLs from any group. Target was 1,000 per class. The primary sample contains **241 phishing groups and 1,000 legitimate groups**. All available qualifying phishing URLs entered. No URL was added to reach a quota.
5. Separately scored all otherwise eligible legitimate URLs from remaining groups having digits in the registrable label, service-name abbreviation evidence, a short alphabetic label, or an R10 character pattern. This deliberately enriched challenge contains **349 URLs from 299 groups** and shares no group with the primary sample. All primary performance estimates exclude it.

| Mutually exclusive primary disposition | Records |
|---|---:|
| Verification before the PhishTank cutoff | 43,627 |
| Insufficient directory or endpoint evidence | 797 |
| Duplicate resource | 31 |
| Group in PhiUSIIL only | 800 |
| Group in Phase 4C only | 95 |
| Group in both prior corpora | 92 |
| Eligible beyond primary target (includes challenge) | 2,643 |
| Selected for primary evaluation | 1,260 |
| **Input records accounted for** | **49,345** |

There were zero cross-class resource conflicts or unscreenable groups among the evidence-eligible unique inputs. Of 300 OpenPhish records, 1 overlapped only PhiUSIIL, 28 only Phase 4C and 11 both. The source-specific ledger and mutually exclusive disposition counts retain the audit trail. [Quality counts](results/evaluation/phase4e/1dd0093af91afc86/quality.csv) · [Snapshot metadata, timestamps and SHA-256 hashes](results/evaluation/phase4e/1dd0093af91afc86/manifest.json)

## Classification and coverage

All three engines scored **1,260/1,260 primary URLs** and **349/349 challenge URLs**. Coverage is conditional on the provenance and overlap checks, including the host check on service-directory links. Classification metrics use only successfully scored URLs. Precision is undefined with no alerts. The confusion matrices use rows for actual class and columns for prediction, both in legitimate/phishing order.

| Primary profile | Cutoff | TP | FP | TN | FN | Accuracy | Precision | Recall | F1 | FPR | FNR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Original baseline | 30 | 1 | 0 | 1,000 | 259 | 79.44% | 100.00% | 0.38% | 0.77% | 0.00% | 99.62% |
| Phase 4B | 30 | 153 | 2 | 998 | 107 | 91.35% | 98.71% | 58.85% | 73.73% | 0.20% | 41.15% |
| Phase 4D | 30 | 161 | 2 | 998 | 99 | 91.98% | 98.77% | 61.92% | 76.12% | 0.20% | 38.08% |
| Each of the three profiles | 60 | 0 | 0 | 1,000 | 260 | 79.37% | Undefined | 0.00% | 0.00% | 0.00% | 100.00% |

At 30 the **paired recall gain was 3.08 percentage points**. A 5,000-replicate percentile bootstrap resampling whole phishing domain groups with shared draws gave an approximate 95% interval of **1.15–5.36 points**. R10 added eight true positives and lost zero. With zero changed decisions across 1,000 legitimate groups, an ordinary bootstrap degenerates. Under independent group sampling the one-sided 95% upper bound on the probability of observing a group with any changed decision is **0.30%**. This is a bound on group discordance under the stated assumption. These intervals omit source bias, mislabels and shared campaigns across different domains. [Paired estimates](results/evaluation/phase4e/1dd0093af91afc86/paired_changes.json)

## Where R10 helped and failed

- **Phishing detections.** Three gains came from consonant runs, three from letter/digit transitions and two from wholly numeric labels. Six had previously scored zero and two had scored five. R09 takes precedence when both rules describe the same label. Every gain was on a root-path URL. Phase 4D detected 152/191 root-path phishing URLs and 9/69 non-root phishing URLs.
- **Remaining misses.** Of 99 primary misses at 30, 53 triggered no rule and 38 triggered only HTTP. Phase 4D detected just 1/8 phishing URLs with query parameters. The much higher overall recall than on development validation reflects a different URL mix, particularly the many digit-bearing hosts. It does not measure a corresponding increase in deployment recall.
- **Primary false positives.** One JustDeleteMe link and one 2FA Directory link triggered R09 in both profiles. The primary legitimate cohort contained 33 mixed-digit and 2 wholly numeric registrable labels, 46 service-name-supported abbreviations and 84 other short alphabetic labels. **None of the 1,000 legitimate labels met an R10 pattern.** In particular, neither wholly numeric control reached the six-digit minimum.
- **Challenge false positives.** Phase 4B flagged 1/349 legitimate URLs (0.29%) and Phase 4D flagged 2/349 (0.57%). The additional false positive was a JustDeleteMe service with adjacent letter/digit transitions. The paired change was **+0.29 percentage points**, approximate interval **0.00–0.88**. Challenge coverage included 50 mixed-digit labels, 105 service-name-supported abbreviations and 194 other short alphabetic labels. Only one satisfied any R10 pattern. Neither sample establishes the false-positive rate among legitimate long numeric or long consonant-heavy names.
- **Workflow coverage.** Primary legitimate URLs included 858 non-root paths, 38 queries, 16 login markers, 21 search markers, 325 application/account markers and one redirect marker. Categories overlap. Redirect behavior was never observed. JDM and 2FA favor service and help workflows. Firefox contributes literal search endpoints and no synthesized queries. The positive/negative mix is 260/1,000, so 98.77% precision is specific to this study prevalence.

The full machine-readable tables include both cutoffs, all three engines, coverage, source and URL strata, and separate challenge results. [Stratified metrics](results/evaluation/phase4e/1dd0093af91afc86/metrics.json) · [False-positive and false-negative rule combinations](results/evaluation/phase4e/1dd0093af91afc86/errors.csv)

## Reproduction

Use the pinned project environment and the original raw PhiUSIIL and Phase 4C inputs. The archived Phase 4E collection directory contains raw source bytes, per-publisher sidecars and the collector availability log. The evaluator validates the hashes without network access. The sample CSV covers the primary and separately marked challenge rows. Its SHA-256 is `f62c9d83585ab6a0b39fd1424fd666d45d32c4d265328cc9fabec6b55c125b94`.

```powershell
.\.venv\Scripts\python.exe phase4e.py datasets/raw/phase4e/20261119T110116Z --output results/evaluation/phase4e-replay
.\.venv\Scripts\python.exe -m pytest -q
```

For a **prospective collection extension**, prespecify a UTC start, a seven-day window and the same sample target before inspecting scores. Run the first command every 12 hours during that window. Run the remaining commands once after collection, substituting the actual start time. The optional cutoff applies to PhishTank verification time and OpenPhish feed publication time. OpenPhish cannot establish the first appearance time of each URL. The historical screen always includes PhiUSIIL and Phase 4C. A separate follow-up study must additionally reserve the screened Phase 4E groups and obtain fresh legitimate controls. Repeated snapshots can contain persistent or duplicated URLs.

```powershell
.\.venv\Scripts\python.exe phase4e_sources.py --parent datasets/raw/phase4e-next
$captures = @(Get-ChildItem datasets/raw/phase4e-next -Directory | Where-Object { Test-Path (Join-Path $_.FullName 'unavailable.json') } | ForEach-Object FullName)
.\.venv\Scripts\python.exe phase4e.py @captures --phishing-published-after 2026-11-20T00:00:00Z --output results/evaluation/phase4e-extension
```

Archive snapshots and exact dates even when a publisher is unavailable. Do not combine prospectively collected results with this primary table without identifying the collection windows. Additional high-value controls include independently documented six-or-more-digit service domains, consonant-heavy acronyms in multiple languages, and verified login/redirect journeys.

**Verification.** The full suite passed **170 tests**. Historical replays in temporary output directories reproduced the original Phase 4 prediction and metric files, Phase 4C’s selected corpus, paired predictions and stratified metrics, and Phase 4D’s paired predictions. The Phase 4D validation replay also checked all 72,224 original baseline/Phase 4B validation prediction rows against their archive. Phase 4E tests cover provenance and freshness, overlap with both reference corpora, conflict quarantine, invalid-input coverage, offline scoring, service-domain binding, template rejection, exact engine pairing, and zero-discordance uncertainty.
