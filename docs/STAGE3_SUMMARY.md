# Stage 3 research summary

December 4, 2026. Stage 3 tested whether new offline URL rules could raise the detector's recall without more false alarms. **No candidate met the acceptance criteria, so the original R01–R10 detector was retained.** All figures are exploratory development results, not independent validation. Full results are in `STAGE3_LOG.md`.

## 1. What was investigated

Five rule types, each with a security reason fixed before testing. Round 1 tested 14 variants at two weights (28 configurations).

| Rule type | Round 1 outcome |
|---|---|
| Suspicious subdomain structure | Advanced |
| A familiar domain embedded in a subdomain | Advanced |
| Brand impersonation and lookalike spelling | Advanced |
| Unicode homographs | No matching examples, so untested |
| Unusual URL encoding | No gain |

Round 2 retested the three advancing types (18 configurations) on harder legitimate URLs. Rules could only add points to the original score.

Acceptance required at least 3 percentage points more recall, with a confidence interval above zero. It also required a false-positive rate (FPR) upper bound of at most 1%, and limits on added false positives overall and by source.

## 2. How overfitting was limited

- The detector was frozen, and experimental rules were kept in separate code.
- Development and validation data were split by domain and by campaign cluster.
- Domains from the published evaluation cohorts and held-out data were excluded.
- Criteria, variants, weights and the eight-brand list were written down before scoring.
- A rule had to gain recall in at least two phishing sources.
- Every configuration was logged, including failures.
- No Stage 3 experiment scored the validation data, and no final test data was collected. Section 6 describes scoring outside Stage 3.

## 3. Additional legitimate URLs

Round 2 added 8,156 URLs on 5,700 domains, downloaded December 4, 2026 from published lists. No listed site was visited.

| Source | URLs | Basis for the legitimate label |
|---|---:|---|
| Wikidata official websites | 3,950 | Current official site of a subject covered by at least three Wikimedia projects |
| US federal website index (GSA) | 3,702 | Government-maintained list |
| Apple password-change URLs | 504 | Reviewed list; the URL must belong to the named site |

Invalid URLs were removed, as were domains found in evaluated, held-out or validation data, in local phishing sources, or in existing development data. Wikidata URLs were sampled by category to favor difficult cases such as login pages, deep links, cloud hosting and complex subdomains.

## 4. Why the proposed rules were rejected

| Development result | Recall gain, mean of sources | Recall gain, pooled | Added FPR, pooled | Within limits |
|---|---:|---:|---:|---|
| Round 1 combination, Round 1 data | +2.27 | +2.50 | +0.08 | Yes |
| Same combination, with the new legitimate URLs | +2.27 | +2.50 | +0.41 | No |
| Best Round 2 combination within limits | +0.28 | +0.33 | +0.04 | Yes |

Values are percentage points. The phishing data was the same in both rounds, so only the false-positive results could change.

- **Subdomain structure** gave the largest gain, but at 30 points it flagged another 2.03% of the federal hostnames.
- **Embedded domains** had 5 false positives among 790 complex-subdomain URLs, where 3 were allowed. Four were library proxies. Without that limit, the best combination would gain only 0.83 points.
- **Brand impersonation** stayed within limits and gained recall in all three phishing sources, but only by 0.24 points.

## 5. Why the original detector was retained

No tested combination reached the required gain within the false-positive limits, and the criteria were not relaxed. The detector's published results on 8,392 URLs therefore still describe the current tool. This does not show that the detector is optimal.

## 6. Limitations

- **Not independent.** The development sources influenced earlier rules, and no validation or final test was run.
- **Labels came from the publishers.** They were not checked individually, and some listed sites may since have been hijacked.
- **The Round 2 FPR is a stress measure.** The baseline's 4.78% is not an everyday rate, because one sampling category closely matches what rule R09 flags. On Round 1 data the baseline FPR was 0.98%, with an upper bound of 1.19%. That already exceeds the 1% criterion, and rules that only add points cannot lower it.
- **Some reserved URLs were scored outside Stage 3.** The later CompPhish evaluation inadvertently scored 80 Stage 3 validation URLs and 245 held-out PhiUSIIL URLs with the frozen detector. Nothing was tuned on them. Separately, all 6,000 PhiUSIIL URLs in the validation data had been scored in Phases 4B and 4D, before Stage 3.
- **Coverage is uneven.** Wikidata favors notable organizations, the federal index covers only the United States, and there were no homograph examples.
- **Some analysis choices followed earlier results.** The Round 2 data and category limit were designed after Round 1, and several descriptive checks were added after Round 2 was scored. The log lists them.
- **Prior exposure.** During an earlier audit, one missed phishing URL with a misspelled Amazon name in its subdomain was seen. The brand rules are general, but this may have influenced them.
- **Plan timing.** Each plan was written before its round was scored, but committed afterward. Git history alone does not prove the order.

## 7. Future research

- Measure FPR on a representative sample of legitimate URLs.
- Revise R09 and R10 instead of adding rules. They caused all 72 baseline false positives on Round 1 data.
- Collect homograph examples and more recent phishing URLs from additional sources.
- Test whether several weak signals work better together than as separate rules.
- Study page content, domain age or reputation data in a separate tool, since these need network access.

Any new detector would need fresh criteria, then validation and an independent final test.
