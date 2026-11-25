# Phase 4C independent external evaluation

On November 19, 2026, the frozen Phase 4B engine detected **304 of 1,000 verified phishing URLs** and flagged **6 of 1,000 editorially selected legitimate URLs** at score ≥30. The original baseline detected 2 and flagged zero legitimate URLs. The improvement recovered 302 more phishing URLs across previously unseen domain groups. The improved engine still missed 696. The [generated evaluation report](results/evaluation/phase4c/e056ea7a014a3c02/report.md) includes comparison charts, threshold results and URL-level subgroup denominators.

## Results

Phishing is the positive class. Coverage was 2,000/2,000 for both profiles. Accuracy, precision, recall, F1, FPR and FNR use successfully scored records. A missing score would count against coverage. Precision is undefined when the detector flags zero URLs.

| Engine | Threshold | TP | FP | TN | FN | Accuracy | Precision | Recall | F1 | FPR | FNR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Baseline | 30 | 2 | 0 | 1,000 | 998 | 50.10% | 100.00% | 0.20% | 0.40% | 0.00% | 99.80% |
| Phase 4B | 30 | 304 | 6 | 994 | 696 | 64.90% | 98.06% | 30.40% | 46.41% | 0.60% | 69.60% |
| Baseline | 60 | 0 | 0 | 1,000 | 1,000 | 50.00% | undefined | 0.00% | 0.00% | 0.00% | 100.00% |
| Phase 4B | 60 | 0 | 0 | 1,000 | 1,000 | 50.00% | undefined | 0.00% | 0.00% | 0.00% | 100.00% |

At 30, the paired recall increase was **30.20 percentage points** (approximate 95% domain-group bootstrap interval 27.40–32.90 points). Phase 4B's recall interval was 27.60–33.10%. All six false positives came from two legitimate groups and triggered only R09. Its FPR interval of 0.00–1.73% extends above the Phase 4B development tolerance of 1%. These intervals represent variation across sampled groups. They omit systematic bias in either source.

Of 696 missed phishing URLs, 587 triggered zero rules and 51 triggered only HTTP. Lowering a positive threshold cannot recover the 587 zero-score cases. The parser and rules operated solely on submitted text. The two publisher archives were collected separately, and the evaluator analyzed their entries offline.

## Observations and provenance

| Publisher | Snapshot evidence | Label policy |
|---|---|---|
| PhishTank | Online-valid CSV gzip, retrieved 2026-11-19 06:44:56 UTC. Publisher modification time 06:22:58 UTC that day. | Require a positive PhishTank ID, explicit verified and online flags, and timezone-bearing submission and verification times in order, no later than retrieval. Retain both timestamps and flags. |
| MedlinePlus.gov, U.S. National Library of Medicine | English and Spanish Health Topic XML generated 2026-11-18, retrieved 2026-11-19 06:44:58 UTC. | Use the exact URL of a resource assigned by editors to a named topic ID, with resource title, publishing organization and information category. Retain topic ID, organization, category, language, snapshot date and source-record ordinal. |

The MedlinePlus evidence supports a legitimate editorial purpose at collection. Individual destinations can change. The PhishTank records also have a time dimension. Although the feed was collected in 2026, 490 of the 1,000 sampled reports were verified before 2026, the earliest in 2021. The design establishes domain-group separation from PhiUSIIL. It cannot establish independence of underlying campaigns, hosting infrastructure or historical reporting sources. [PhishTank feed definition](https://phishtank.org/developer_info.php) · [MedlinePlus XML documentation](https://medlineplus.gov/xml.html) · [NLM editorial selection criteria](https://medlineplus.gov/about/using/criteria/)

The publisher sidecars record endpoint, local filename, retrieval timestamp, Last-Modified and SHA-256. The run manifest also records terms and use restrictions. PhishTank directs users to the current Cisco terms. NLM requests attribution to MedlinePlus.gov and distinguishes government-produced material from separately licensed material. Raw archives and record-level derivatives stay in the project's ignored data/results directories. Reproduction requires access to the same archive bytes. [PhishTank terms](https://phishtank.org/terms.php) · [MedlinePlus use and copyright](https://medlineplus.gov/about/using/usingcontent/)

## Group screening and sampling

1. Validate archived bytes and source provenance. Assign exactly one disposition per source record. Exclude missing URLs and insufficient evidence. Conflicting claims from the two sources quarantine the resource, even if one claim lacks qualifying evidence.
2. For duplicate and conflict checks, compare normalized scheme, hostname, effective port, user information, path and query. An empty path matches a root path. Ignore fragments for this check, retain query values and order, and preserve the original URL string for scoring. Keep the earliest occurrence in each archive after exclusions.
3. Reproduce the seed-42 grouping from `dataset_utils.assign_partitions`. Use the bundled public suffix list with private boundaries, then a normalized hostname fallback. Exclude groups found **anywhere** in the original fingerprinted PhiUSIIL corpus, including its outer test split. A rejected URL may retain a group if its explicit HTTP(S) authority parses on its own. Exclude unscreenable hosts before sampling and count them separately. This makes the reported detector coverage conditional on independence screening.
4. Select at most 1,000 URLs per class. Rank by SHA-256 of the fixed salt and resource identity. Take one URL per group before taking a second from any group, continuing in rounds until the target or the class pool is exhausted. This weights domain diversity more heavily than natural URL traffic. Labels, group identity and record identity determine selection. Scores enter only after selection.
5. Use `phase4b.compare` to call the original baseline and Phase 4B profiles on identical selected rows. Both cutoffs are inclusive. Retain the Phase 4B working FPR tolerance of 1% as context. The replay verifies the consolidated detector, configuration, parser, comparison code, grouping code, metric code, IDNA version and bundled suffix data before scoring. Archived manifests retain the original source fingerprints. The pipeline contains no model fitting or threshold search.

| Disposition | PhishTank | MedlinePlus |
|---|---:|---:|
| Source records | 43,668 | 52,602 |
| Missing required editorial evidence | 0 | 1,490 |
| Duplicate resource | 138 | 19,716 |
| Could not establish domain group | 22 | 0 |
| Group present in PhiUSIIL | 24,924 | 25,882 |
| Eligible after screening | 18,584 | 5,514 |
| Eligible, beyond sample target | 17,584 | 4,514 |
| **Selected** | **1,000** | **1,000** |

All other exclusion reasons, including conflicting labels, had zero records. PhiUSIIL overlap affected 1,863 distinct PhishTank groups and 181 MedlinePlus groups. The clean pools contained 11,307 and 332 groups, respectively. The sample represented 1,000 phishing groups and all 332 remaining legitimate groups (at most six legitimate URLs per group). The selected groups were disjoint across classes as well.

## What generalizes

The direction of the recall gain replicated on this external cohort. Its magnitude differed from the grouped development result of 13.97% improved recall. Similar observed FPRs (0.60% externally and 0.65% in development) conceal different evidence. The development legitimate URLs were all HTTPS root URLs. The external legitimate cohort contained 945 non-root URLs and 47 with query strings. Zero out of 47 query-bearing legitimate URLs triggered at 30, which gives limited information about false alerts on query-heavy applications.

Improved recall was 13/90 (14.44%) on phishing URLs with queries and 291/910 (31.98%) without queries. It was 50/107 (46.73%) on HTTP and 254/893 (28.44%) on HTTPS. These are descriptive comparisons. URL characteristics co-occur, and each label comes from a single publisher. Source-specific recall is estimable for PhishTank and FPR for MedlinePlus. The 98.06% precision reflects a 50% phishing sample. Its deployment value depends on actual prevalence.

Further development is justified by the 696 misses, including 587 with no lexical signal recognized by either profile. Keep this cohort for reporting. Develop candidates on separate data. For the next evaluation, use a later, separately verified phishing collection across multiple reporting channels and independently reviewed legitimate resources from multiple sectors, including sign-in, search and redirect workflows. Exclude groups seen in both earlier corpora, prespecify thresholds and sampling, and report class-conditional rates and coverage with group-aware uncertainty. A deployment precision claim also needs an independently measured traffic prevalence.

## Reproduce the run

From the repository root on Windows, use the pinned environment and the original PhiUSIIL reference at `datasets/raw/PhiUSIIL_Phishing_URL_Dataset.csv`. The reference SHA-256 is `a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6`. The [Phase 4B protocol](PHASE4B.md) documents the original two-column external command. Phase 4C adds source verification, auditable selection, stratification and charts around the same paired scoring function.

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe phase4c.py datasets/raw/phase4c/20261119T064455Z --output results/evaluation/phase4c-replay
.\.venv\Scripts\python.exe -m pytest -q
```

The archived folder contains the following two inputs and matching `phishtank.json` and `medlineplus.json` sidecars. Preserve all four files for exact replay. A later live feed will produce a different cohort.

| Archive | SHA-256 |
|---|---|
| `online-valid.csv.gz` | `8aad4719b1e657b346d0b5a504e52241d02e2b3dc61ab45ae52bbb3763e8499b` |
| `mplus_topics_compressed_2026-11-18.zip` | `9cdeea9d3a01d0220e25385f1f605255812387f71d14ff42ce0034d787f174c8` |

For a **fresh snapshot**, run the separate collector once. It fetches the official PhishTank online-valid CSV gzip and the newest dated compressed Health Topic XML from the MedlinePlus index. Its only network destinations are the allowlisted publishers. It writes a new UTC-dated folder and prints its path. Use that path with the offline evaluator.

```powershell
$snapshot = .\.venv\Scripts\python.exe phase4c_sources.py
if ($LASTEXITCODE -eq 0) { .\.venv\Scripts\python.exe phase4c.py $snapshot }
```

The local run directory is `results/evaluation/phase4c/e056ea7a014a3c02/`. The selected CSV SHA-256 is `474357f31492e47a8da0c327e62fbd817ca5f215f4be4acf439157620c1da1df`. The paired prediction CSV SHA-256 is `e8282d2497b9c7125954846b0e12b1f6aa359e40f99503dd05b0df4deb0c7506`. Both hashes matched on replay when the group uncertainty report was added. The evaluator protects existing run directories from replacement.

| Output | Use |
|---|---|
| `comparison.json`, `paired_records.csv` | Provenance, code and runtime fingerprints, confusion matrices, counts and rule IDs per profile |
| `selection_ledger.csv`, `selected.csv` | One disposition per input and the exact scored strings. Join on `source_record`, then use source and one-based `record` to locate the original evidence. |
| `strata.json`, `score_distribution.csv` | Both thresholds by source, protocol, path, query and URL length, plus exact score frequencies by class |
| `cluster_intervals.json`, `report.md`, two PNGs | Domain-group intervals, technical results, operating-point comparison and score distributions |

Full automated verification passed **143 tests**. The Phase 4C tests cover evidence handling, timestamp order, conflicting labels, snapshot substitution, unseen-domain selection, recoverable parser rejections, coverage, pairing, zero-denominator metrics, report generation, network isolation during scoring and publisher redirect boundaries.
