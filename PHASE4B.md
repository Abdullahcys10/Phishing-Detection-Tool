# Phase 4B development validation

This is the historical nine-rule study. The final dashboard and CLI now use Phase 4D. [Final profile and entry points](README.md#engine-versions-and-evaluation-replay)

The original detector flagged 128 of 14,626 phishing URLs on the new development validation split. Adding one domain-label rule raised this to 2,043. It also flagged 140 of 21,486 legitimate URLs. The gain is 13.09 percentage points of recall at a cost of 0.65 percentage points of false-positive rate. The 800-URL Phase 4 test set was excluded from all Phase 4B experiments.

## Data and separation

PhiUSIIL supplies 0 for phishing and 1 for legitimate. We read the original URL and label and verified the source CSV SHA-256 against the Phase 4 artifact. Of 235,795 source records, 425 were consistent duplicates and zero URL groups had conflicting labels. Deduplication trims surrounding ASCII spaces. The parser retains the path and query, normalizes case and IDNA in the hostname, and uses the bundled suffix list, including private suffix entries. All 3,200 archived development examples reproduced their labels, group IDs, baseline scores, levels, and rule lists. The original engine, configuration, and parser hashes matched the archive before the experiment. [UCI dataset and labels](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset)

We reproduced the original seed-42 domain partition on the entire CSV. Only the outer development pool of 185,397 records entered this study. Within it, a second deterministic hash of the original domain-group ID reserved about one fifth of groups for validation. A group is the registrable domain, normalized hostname when appropriate, or a separate input-derived key for invalid URLs. No group crosses the inner split or the original outer split.

| Partition | Eligible | Scored phishing | Scored legitimate | Rejected |
|---|---:|---:|---:|---:|
| Exploration | 149,285 | 62,807 | 86,473 | 5 |
| Development validation | 36,112 | 14,626 | 21,486 | 0 |

The exploration set contained 126,771 scored groups. Validation contained 31,453 groups. We screened and compared candidates on exploration only, then froze the rule and both cutoffs before evaluating validation. Earlier Phase 4 work had already summarized a sample of this same outer development pool. These are within-corpus development results.

## Why the baseline missed phishing

In exploration, 28,122 phishing URLs triggered zero rules and 30,974 triggered HTTP alone for five points. Existing rules fired as follows. Counts refer to scored URLs and can overlap.

| Rule | Phishing | Legitimate |
|---|---:|---:|
| R01 HTTP | 32,669 | 0 |
| R02 IP literal | 355 | 0 |
| R03 URL over 120 characters | 2,155 | 0 |
| R04 contextual keywords | 547 | 3 |
| R05 more than three subdomain labels | 872 | 1 |
| R06 suspicious characters | 11 | 0 |
| R07 configured brand tokens | 71 | 5 |
| R08 internationalized hostname | 92 | 0 |

The strongest single separator by frequency was HTTP. Every legitimate exploration URL used HTTPS, had an empty or root path, and lacked a query. The parser preserved that composition from the source text. Of the phishing URLs, 45,022 also had an empty or root path. Increasing the HTTP weight enough to flag every HTTP URL, or treating any nonempty path as suspicious, would largely reward how this dataset was assembled. R02, R03 and R05 provided some discrimination. R04 was uncommon, and R06–R08 offered little population coverage here. Low support alone gives insufficient evidence to remove a rule.

## Candidate evidence and selection

Prior work supports investigating lexical length and tokens in hostnames and paths. Its reported performance does not transfer to this engine. We used the literature to choose candidate measurements and estimated their effects locally. [Ma et al., *Beyond Blacklists*](https://cseweb.ucsd.edu/~jtma/papers/beyondbl-kdd2009.pdf)

The working tolerance was at most 1% observed exploration FPR. This is a study choice, not an operational guarantee. Eight candidate masks were compared at weights 15, 25, and 30, and cutoffs 25, 30, and 40. The baseline was also scored at all three cutoffs. The masks included two-of-three length/digit/hyphen combinations, entropy combinations, two simpler structural patterns, and their union. Some candidates were developed after seeing initial exploration counts. The validation set played no role in that refinement.

| Exploration candidate at weight 30 and cutoff 30 | Recall | FPR |
|---|---:|---:|
| Baseline | 0.68% | 0.00% |
| At least two of length ≥16, digits ≥3, hyphens ≥1 | 16.82% | 2.10% |
| At least two of length ≥20, digits ≥4, hyphens ≥2 | 9.99% | 0.34% |
| Entropy ≥3.5 bits/character plus ≥3 digits or ≥2 hyphens¹ | 10.83% | 0.34% |
| Long, multiply hyphenated label alone | 7.84% | 0.54% |
| Digit-heavy mixed label alone | 8.00% | 0.20% |
| Either of the last two patterns | **13.06%** | **0.73%** |

¹ The entropy requirement applies to both alternatives. Entropy alone crossed 3.5 in 5,913 legitimate examples. The broader two-of-three combination exceeded the FPR budget. The narrower entropy combination is a lower-FPR alternative if review capacity is limited.

Relaxing R03 to 80 characters would match 6,741 phishing and zero legitimate exploration URLs. Reducing the subdomain limit to two would match 2,776 phishing and 141 legitimate. Neither condition establishes deception, and ordinary long URLs with paths are absent from the legitimate comparison. Any query occurred in 4,069 phishing URLs, a query value starting with an HTTP(S) URL in 356, four example shortening hosts in 448, and an unusual port in 14. A narrow brand-plus-action pattern matched one. Given the source imbalance, ordinary uses of redirects and shortening services, and low support for the brand/port checks, none was promoted to a standalone flag.

**Selected change.** R09 examines the ASCII registrable label outside the public/private suffix. It contributes 30 points once if either condition holds:

- The label has at least 16 characters and two or more hyphens.
- The label contains letters and at least four digits, with digits occupying at least one quarter of its characters.

The length and density requirements limit matches on ordinary short hyphenated names and long names containing a year. IP addresses, Punycode domain labels, unresolved suffix boundaries, subdomains, paths, and query values do not contribute to R09. Each match explains which condition fired and reports the observed counts. The existing eight rules retain their scoring. With the new rule weighted at 25, recall reached only 4.12% at cutoff 30. At weight 30, lowering the cutoff to 25 gained just 0.15 percentage points over cutoff 30. We retained the original 30 and 60 operating points.

## Paired development validation results

Each metric uses the same 36,112 scored records. Phishing is positive. Confusion counts are shown explicitly. A zero denominator yields undefined precision.

| Profile and cutoff | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Baseline ≥30 | 128 | 0 | 21,486 | 14,498 | 100.00% | 0.88% | 1.74% | 0.00% |
| Improved ≥30 | 2,043 | 140 | 21,346 | 12,583 | 93.59% | 13.97% | 24.31% | 0.65% |
| Baseline ≥60 | 0 | 0 | 21,486 | 14,626 | Undefined | 0.00% | 0.00% | 0.00% |
| Improved ≥60 | 3 | 0 | 21,486 | 14,623 | 100.00% | 0.02% | 0.04% | 0.00% |

At the primary cutoff, accuracy rose from 59.85% to 64.77%. FNR fell from 99.12% to 86.03%. Giving each phishing domain group equal weight within the phishing class, average group recall rose from 0.29% to 16.17%. Precision depends on prevalence. These URL scores are heuristic points.

| Actual class and profile | Score 0 | Scores 1–29 | Scores 30–59 | Scores 60–100 |
|---|---:|---:|---:|---:|
| Phishing, baseline | 6,213 | 8,285 | 128 | 0 |
| Phishing, improved | 4,805 | 7,778 | 2,040 | 3 |
| Legitimate, baseline | 21,483 | 3 | 0 | 0 |
| Legitimate, improved | 21,343 | 3 | 140 | 0 |

**False positives.** All 140 were distinct legitimate domain groups, scored 30, and triggered only R09. One hundred matched the long hyphenated pattern and forty matched the digit-heavy pattern. Lexical structure also occurs in legitimate names. Every legitimate validation URL used HTTPS and an empty or root path, so the observed FPR gives limited evidence about false alarms on ordinary login, search, redirect, and application URLs.

**False negatives.** Of 12,583 remaining misses, 4,805 triggered zero rules and 7,284 triggered only HTTP. The remaining 494 triggered other combinations below 30. An ordinary-looking URL can lead to a phishing page. Lowering a positive cutoff cannot recover the zero-score cases, and labeling all zero scores would also flag 21,343 legitimate URLs on this split.

## Reproduction and independent evaluation

**Automated verification.** The full suite passed 137 tests with zero failures. New regression cases exercise both lexical boundaries, single counting when both patterns match, excluded hostname forms, compatibility with the baseline result schema, group separation, and external-corpus overlap removal. All eleven archived Phase 4 output files retained their original SHA-256 hashes.

The original engine is retrievable from Git commit `399d9e7acc0e9e7186e6542ee514dff1ef91d777` (`detector.py`, `config.py`, `url_features.py`). The Phase 4 archive under `results/evaluation/sample-2000-seed-42/` retains its original artifacts and fingerprints. Replays use `analyze_url_baseline()` and `analyze_url_phase4b()` for the original baseline and Phase 4B profiles. The dashboard and CLI use the final `analyze_url()` profile.

```powershell
.\.venv\Scripts\python.exe phase4b.py explore
.\.venv\Scripts\python.exe phase4b.py validation
.\.venv\Scripts\python.exe -m pytest -q
```

The first command produces feature counts and the complete candidate grid under `results/evaluation/phase4b/`. The second writes paired predictions by source record, point-by-point score distributions, coverage, group-weighted flag rates, error combinations, source hashes, and metrics under `validation/`. Each stage stops if its results already exist. Use `--output` with a fresh folder to repeat a run. No submitted URL is opened or resolved.

For the next independent evaluation, freeze this revision, weights, cutoffs, and the FPR target in advance. Obtain a separately collected, preferably later-dated labeled corpus with ordinary deep links, redirects, local-language names, and realistic legitimate traffic. Retain collection dates and provenance. Map its original labels explicitly into columns `URL,label` with phishing = 0. Run both fixed profiles once:

```powershell
.\.venv\Scripts\python.exe phase4b.py external --dataset datasets/raw/independent.csv
```

The external command rejects the original CSV by fingerprint, deduplicates the supplied corpus, and excludes groups present anywhere in PhiUSIIL before scoring. It reports the exclusion count, parser coverage, both operating points and error breakdowns in a corpus-specific folder. Group isolation cannot establish provenance or exclude related campaigns on different domains. Report those limits alongside results at the deployment prevalence. Any later revisions informed by this evaluation require another fresh holdout.
