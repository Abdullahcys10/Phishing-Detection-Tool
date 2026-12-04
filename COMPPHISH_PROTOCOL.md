# CompPhish 2026 external evaluation protocol

Written December 4, 2026, before the detector was run on any CompPhish URL. The frozen R01–R10 detector, its weights and its thresholds do not change. The evaluation runs once. Any deviation goes in the report.

## Data

`datasets/raw/Mapping_File.xlsx`, SHA-256 `e6dda6a21d925f8aba36090f295b08e9808a5dfe8dd3276bf8cd82022855f14a`. CompPhish version 4 (DOI 10.17632/fmbs4kp9wz.4, CC BY 4.0, published August 24, 2026). The record gives a collection period of September 2024 to August 2025, phishing URLs from PhishTank and OpenPhish, and legitimate URLs from a DataForSEO top-1000 list. Its file checksums were not available, so the local copy was matched to the record by its counts only.

One worksheet, 15,358 records, columns `serial_number`, `url` and `label`. Label 0 is legitimate (8,154) and label 1 is phishing (7,204). This project uses the opposite convention, so labels are converted for scoring and the original label is kept. Only URLs and labels are used.

## Preparation, decided before scoring

- URLs are scored exactly as written. Every record has an `http://` or `https://` scheme, so none is added.
- URLs the parser rejects get no score and are reported separately by class. Recall is also shown with rejected phishing URLs counted as missed.
- Repeated URLs (same scheme, host, port, path and query after normalization) are scored once, keeping the first in file order. Nothing is deleted: every record stays in the saved predictions with its status.
- A record overlaps if its registrable domain appears in any earlier project data: the four published cohorts, Stage 3 development, validation and Round 2 data, or the full PhiUSIIL, PhishVN, PhishTank, OpenPhish, MedlinePlus, JustDeleteMe, 2FA Directory and Firefox archives. Stage 3 validation URLs are read only for this check.

## Analysis sets

1. **Complete eligible:** every valid, non-repeated URL.
2. **Strict domain-disjoint:** the same, without overlapping domains. This is the main result.
3. **One per domain:** set 2 with one URL per domain and class, chosen by fixed hash. This shows whether domains with many URLs drive the result.

## Measures

Phishing is the positive class. Thresholds are 30 (main) and 60. TP, TN, FP, FN, accuracy, precision, recall, F1 and FPR are reported; precision is undefined if nothing is flagged. Recall and FPR get 95% intervals: a bootstrap over domains (2,000 resamples, seed 20261204) for sets 1 and 2, and an exact binomial interval for set 3. Rule frequencies, zero scores and error patterns are descriptive. No rule, weight or threshold will be changed because of them.

## Before scoring

The first and last few rows and the 45 URLs rejected by the parser were viewed while checking the file. No score was calculated.

---

## Addendum, written after the evaluation (December 4, 2026)

The text above is unchanged from before scoring (SHA-256 `7055157a69bb9338d7b9ab486fc885bec6bbc8f387b394e9942201deaca1ef05`, without this addendum).

### Correction

The protocol says Stage 3 validation URLs are read only to check for overlap. That was not enough to keep them from being scored. The complete eligible set inadvertently included 325 reserved URLs that also appear in CompPhish:

- 80 URLs from the Stage 3 validation partition (26 phishing, 54 legitimate).
- 245 legitimate URLs from PhiUSIIL's unscored held-out data.

The strict set contains none of them. The detector was frozen, nothing was tuned, and the results below are kept as first calculated.

### Results at threshold 30

| Set | Phishing | Legitimate | TP | TN | FP | FN | Accuracy | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Complete eligible | 7,128 | 8,084 | 1,958 | 8,040 | 44 | 5,170 | 65.72% | 97.80% | 27.47% | 42.89% | 0.54% |
| Strict domain-disjoint | 5,069 | 5,246 | 1,897 | 5,206 | 40 | 3,172 | 68.86% | 97.93% | 37.42% | 54.15% | 0.76% |

At threshold 60, each set has one true positive and no false positives. Another 45 phishing URLs were rejected by the parser.

CompPhish is a partially overlapping external benchmark. Report both sets together. Strict recall is higher partly because removing overlapping domains also removed many phishing URLs on shared services, which the detector rarely catches. PhishTank and OpenPhish also supplied earlier cohorts.
