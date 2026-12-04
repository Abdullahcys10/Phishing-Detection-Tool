# Stage 3, Round 2 plan

Written December 4, 2026, after Round 1 and before any Round 2 scoring. `STAGE3_PROTOCOL.md` still applies. This file only adds what Round 2 needs.

**Question.** Do the three advancing candidates keep their low false-positive rates on harder legitimate URLs? Phishing data and rules are unchanged from Round 1, so Round 2 cannot show a larger recall gain than those rules already have. No rule, variant or weight is added.

## New legitimate development data

Collected December 4, 2026 by `stage3_collect.py` from published lists only. No listed URL was visited. Raw files, hashes, licenses and exact queries are stored in `datasets/raw/stage3/20261204T054307Z/` (local only).

| Source | License | Why the label is credible |
|---|---|---|
| `gsa`: US General Services Administration federal website index | CC0 | Government-maintained list of public federal sites; names under .gov and .mil are restricted |
| `apple`: password-change URLs from Apple's password-manager-resources | MIT | Reviewed contributions; the URL must belong to the named site |
| `wikidata`: official websites | CC0 | Current, non-deprecated official website of an item with articles in at least three Wikimedia projects |

**Quality control.** Invalid URLs were removed. So were all domains, and campaign templates, found in the published cohorts, the PhiUSIIL held-out data, the PhishVN test split or the Stage 3 validation partition. Validation URLs and domain IDs were read only for this exclusion. Domains named by any local phishing source were removed as ambiguous, as were domains already in the Round 1 development data. Wikidata notes that some listed official sites have since been hijacked; nothing here can detect that without visiting sites, so some label noise remains.

**Selection.** One URL per domain. For Wikidata, up to 800 domains per category (cloud-hosted, complex subdomain, login, deep link, query parameters, internationalized, unusual hostname) by fixed hash; a URL can have several categories. `gsa_hosts` adds up to 3,000 federal hostnames as an extra check, since many share a domain. **Bias:** difficult categories are deliberately oversampled, so these false-positive rates describe a stress test, not everyday traffic. Wikidata favors notable organizations, and GSA is United States only.

## Analysis

- Candidates 1–3 from Round 1, with their 9 variants at 30 and 15 points (18 configurations), selected by the rules in protocol section 4, on Round 1 development data plus the new data.
- `gsa_hosts` and `deep_links` count toward source limits but not pooled totals.
- Macro (mean across sources) and pooled figures are both reported for recall and FPR.
- **Extra gate:** no category with at least 500 URLs in the new data may gain more than 0.5 percentage points of false positives.
- A candidate set is **ready for validation** only if the combination gains at least 3 points of macro recall, its 95% interval is above zero, and all limits hold. The 1% FPR upper bound is a final criterion, so it is reported here but does not decide readiness.
- The development baseline already exceeds that bound (1.19% in Round 1). Rules that only add points cannot reduce existing false positives.
