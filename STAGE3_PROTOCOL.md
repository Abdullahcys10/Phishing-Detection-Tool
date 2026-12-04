# Stage 3 protocol: improving recall without overfitting

Written December 4, 2026, before any Stage 3 rule was scored. Each result file records this document's SHA-256. Do not edit it after experiments start; record any deviation in `STAGE3_LOG.md`.

The frozen R01–R10 detector (`detector.analyze_url()`, cutoff 30) is the baseline and is never modified. Experimental rules live in `stage3_rules.py`. They can only add points to the baseline score.

## 1. Development data

`stage3_data.py` builds both partitions from local files. No URL is visited.

| Source | Class | Records used |
|---|---|---|
| `phiusiil` | Both | Original development groups only |
| `phishtank` | Phishing | Phase 4C snapshot records that were never selected for a cohort |
| `phishvn` | Both | Official train and validation splits, gold and silver tiers, `https://` supplied when missing |
| `services` | Legitimate | Unselected JustDeleteMe, 2FA Directory and Firefox links from Phase 4E |
| `medlineplus` | Legitimate | Unselected Phase 4C links |
| `deep_links` | Legitimate | Extra check: every `services` and `medlineplus` link, one per hostname |

**Leakage controls.** Domains in the four published cohorts, the Phase 4E challenge sample and the PhiUSIIL held-out partition are removed. Domains are joined into campaign clusters when they share a numbered name template or a path of 25 or more characters. A cluster touching any removed domain is removed entirely. Clusters are split 60/40 into development and validation by a fixed hash. Exact duplicates and URLs with conflicting labels are removed. Each domain supplies one URL per class, and each source at most 3,000 per class and partition.

**Known limits.** These sources influenced earlier rules, so validation here is not an independent test. PhiUSIIL legitimate URLs are all HTTPS homepages. For that reason no rule may use the scheme, path length or path depth.

## 2. Candidates

Each needs a security reason that does not depend on these datasets. Every variant is tried at 30 points (flags alone) and 15 points (supporting evidence). No other weights or cutoffs are allowed.

| Candidate | Reason | Variants |
|---|---|---|
| 1. Subdomain structure | Attackers generate disposable hostnames, but R09 and R10 check only the registrable label | R09/R10 patterns unchanged; longest label ≥16; longest label ≥24 |
| 2. Embedded domain | Readers trust a familiar domain on the left of the address | `name.com`, `.net` or `.org` inside the subdomain; the same plus the `name-com` form |
| 3. Brand impersonation | Victims recognize brand names, and R07 sees only whole words in the registrable label | Brand word in a subdomain; brand joined to other text; one-character or digit lookalike; all three |
| 4. Homograph | Unicode letters can imitate Latin ones | Decoded label spells a brand; label mixes Latin with Cyrillic or Greek |
| 5. URL encoding | Encoding letters or encoding twice has little legitimate purpose and hides words | Double encoding in the path; encoded letters or digits in the path; either |

**Brand list.** The seven brands named in the text of Check Point's Q3 2026 brand phishing report (October 16, 2026), plus PayPal from the frozen configuration: Microsoft, Apple, Google, LinkedIn, Amazon, YouTube, Dropbox, PayPal. It will not be extended during Stage 3.

## 3. Metrics

- **Recall** is the unweighted mean across phishing sources with at least 300 domains, so that no source dominates.
- **False-positive rate (FPR)** is pooled over legitimate domains, excluding `deep_links`.
- **Paired recall interval:** 2,000 bootstrap resamples of campaign clusters, seed 20261204, percentile method. Both detectors are scored on the same resampled records.
- **FPR upper bound:** one-sided exact (Clopper–Pearson).
- **Source limits** apply to legitimate sources with at least 500 records, including `deep_links`. Smaller sources are reported but not used as a gate.
- Precision, F1 and confusion matrices are reported for both detectors. They depend on class balance.

## 4. Selection on development data

A configuration is eligible if it adds at most 0.25 percentage points to overall FPR and at most 0.5 points in every represented source. For each candidate, take the eligible configuration with the largest recall gain; ties go to the earlier variant and then to 30 points. The candidate advances only if its gain is positive overall and in at least two phishing sources. As a cross-source check, selection is repeated with each phishing source left out, and the chosen configuration is scored on that source.

The combination contains every advancing candidate. If it breaks a limit, remove the candidate with the least recall gain per added false positive until it passes.

## 5. Validation, run once

Configurations are frozen and hashed first. The baseline, each advancing candidate and the combination are then scored once. With k configurations compared, intervals use confidence 1 − 0.05/k. The **combination** must meet all of these:

| Criterion | Limit |
|---|---|
| Recall gain | At least 3 percentage points, with an interval above zero |
| FPR upper bound | At most 1% |
| Added FPR, overall | At most 0.25 percentage points |
| Added FPR, any represented source | At most 0.5 percentage points |

If it fails, the original baseline is retained. Changing rules after seeing validation results makes this partition development data, and a new validation set is then required.

## 6. Independent final test (not collected yet)

Collection needs separate approval, starts after the experimental detector is frozen and hashed, and downloads published lists only. Listed URLs are never visited.

- **Phishing, at least 1,000 domains from at least three sources, none above half:** PhishTank verified records and OpenPhish records first reported after the freeze, and the CERT Polska Warning List, which this project has not used. Warning List entries are domains only, so `https://` is supplied and they are reported separately.
- **Legitimate, at least 5,000 domains:** URLs from a Common Crawl index, sampled by fixed hash from Tranco-listed domains. At least 50% must have a path, 20% a subdomain other than `www`, and 20% a country-code domain. Login and account pages are kept, not filtered out.
- **Period:** 14 consecutive days beginning at least one day after the freeze, extended to at most 60 days if minimums are not met. If they are still not met, report the shortfall instead of relaxing the rules.
- **Labels:** Phishing needs publisher confirmation. Legitimate means Tranco-listed and absent from every phishing list collected. Conflicting, withdrawn or unconfirmed records are excluded and counted.
- **Exclusions:** Any domain or campaign cluster present in Stage 3 data, the published cohorts or any archived snapshot.
- **Sampling:** One URL per domain by fixed hash, with preprocessing identical to section 1. Parser rejections count against coverage.
- **Scoring:** Hash the file, then score the baseline and the one frozen experimental detector once on identical records. The section 5 limits apply with k = 1.
