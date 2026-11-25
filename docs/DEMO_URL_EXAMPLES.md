# CYS 502 live demonstration: real dataset URL examples

Prepared on November 24, 2026 using the existing local CSV files and the final `detector_phase4d.analyze_url()` implementation, R01-R10, with its default settings. Every URL below is copied exactly from its source URL field and analyzed as text offline. No dataset URL was opened, fetched, resolved through DNS, or followed. Network entry points were blocked during the scan and verification; the parser uses its bundled suffix snapshot with downloads disabled.

The fixed bands are **Low Risk 0-29**, **Suspicious 30-59**, and **High Risk 60-100**. Scores sum the triggered rule weights, capped at 100; they are heuristic indices, not probabilities. All ten rules were checked for each selected example.

**Row convention:** a source record is the 1-based CSV data-record number, excluding the header. It is not a physical text-line number. Its zero-based pandas index is one less.

## Copy-ready examples

### Example 1 - Legitimate / Low Risk

```text
https://www.microsoft.com
```

- **Dataset:** `datasets/raw/url_test.csv`; exact source field `url`.
- **Row identifier:** source record **6,982**; zero-based pandas index `6981`.
- **Source ID:** `id = e6764bf6-7193-51b5-a2d9-d6c9b8a9b6fd`; `source = tinnhiem_org`; `tier = gold`; `split = train`.
- **Actual dataset label:** **Legitimate** (`label = benign`).
- **Phase 4D risk score:** **0/100**.
- **Risk classification:** **Low Risk**.

**Triggered rules:** none (`triggered_rules = []`). All ten rules were checked; their conditions were not met, so the score is 0.

**Explanation for the professor:** The dataset labels this Microsoft URL legitimate. It uses HTTPS and the configured reference domain microsoft.com, and none of the ten rules trigger, so its score is 0. Low Risk means little suspicious URL-text evidence; it does not guarantee safety.

### Example 2 - Phishing / Suspicious

```text
http://www.microsoft-update.bid
```

- **Dataset:** `datasets/raw/PhiUSIIL_Phishing_URL_Dataset.csv`; exact source field `URL`.
- **Row identifier:** source record **195,608**; zero-based pandas index `195607`.
- **Source ID:** `FILENAME = mw30425.txt`.
- **Actual dataset label:** **Phishing** (`label = 0`).
- **Phase 4D risk score:** **35/100**.
- **Risk classification:** **Suspicious**.

**Triggered rules and exact engine explanations:**

| Rule | Points | Explanation |
|---|---:|---|
| R01 - HTTP Usage | 5 | The URL uses HTTP instead of HTTPS. |
| R04 - Suspicious Keywords | 10 | Phishing-related keywords appear in the hostname (update). |
| R07 - Possible Brand Impersonation | 20 | The registered domain contains brand tokens (microsoft) outside their configured reference domains. |

Only the rules in this table triggered.

**Explanation for the professor:** The dataset labels this URL phishing. HTTP, the update keyword, and a Microsoft token outside the configured microsoft.com reference domain contribute 5 + 10 + 20 = 35 points, so the engine classifies it as Suspicious.

### Example 3 - Phishing / High Risk

```text
http://www.microsoft-update-cdn.com
```

- **Dataset:** `datasets/raw/PhiUSIIL_Phishing_URL_Dataset.csv`; exact source field `URL`.
- **Row identifier:** source record **138,406**; zero-based pandas index `138405`.
- **Source ID:** `FILENAME = mw63246.txt`.
- **Actual dataset label:** **Phishing** (`label = 0`).
- **Phase 4D risk score:** **65/100**.
- **Risk classification:** **High Risk**.

**Triggered rules and exact engine explanations:**

| Rule | Points | Explanation |
|---|---:|---|
| R01 - HTTP Usage | 5 | The URL uses HTTP instead of HTTPS. |
| R04 - Suspicious Keywords | 10 | Phishing-related keywords appear in the hostname (update). |
| R07 - Possible Brand Impersonation | 20 | The registered domain contains brand tokens (microsoft) outside their configured reference domains. |
| R09 - Unusual Domain Label Structure | 30 | The 20-character domain label contains 2 hyphens. |

Only the rules in this table triggered.

**Explanation for the professor:** This is a genuine phishing-labeled dataset URL that reaches High Risk. It has the same three signal types as Example 2, plus a 20-character registrable label with two hyphens. R09 adds 30 points, giving 5 + 10 + 20 + 30 = 65 without any rule or threshold changes.

## Dataset inspection and search coverage

The inspected local documentation was [README.md](../README.md), [PHASE4D.md](../PHASE4D.md), [dataset_utils.py](../dataset_utils.py), the PhishVN [data dictionary](../datasets/raw/data_sources.md), and its [datasheet](../datasets/raw/schema.md). Actual CSV headers and label values were checked against these documents.

- **PhiUSIIL:** 56 columns and 235,795 raw records: 100,945 with `label = 0` (phishing) and 134,850 with `label = 1` (legitimate). The relevant original fields are `URL`, `label`, and `FILENAME`. Scoring used only the URL text; the other precomputed URL/page features were ignored. The existing `load_dataset()` removed 425 consistent duplicates, leaving 235,370 eligible unique records. There were no missing URLs, missing/unsupported labels, or conflicting-label URL groups. Five eligible phishing records failed hostname validation and received no score. The remaining 235,365 records were scored with Phase 4D.
- **PhishVN:** the local `url_test.csv` has 29 columns and 36,909 records: 25,905 `phishing` and 11,004 `benign` (legitimate). Its relevant fields are `url`, `url_norm`, `label`, `id`, `source`, `tier`, and `split`. All 36,909 records actually have `split = train`, despite the filename; these are demonstration selections, not a new held-out evaluation. The file contains 6,640 gold, 6,440 silver, and 23,829 bronze records. No missing/unsupported labels, missing URL values, conflicting-label URL groups, or duplicate URL texts were found in either inspected URL field.
- **PhishVN scheme handling:** 35,042 original `url` values lack the explicit HTTP(S) scheme required by the final engine. They return a validation error, not a Low Risk score. Only 1,867 original `url` values can be scored as supplied. The existing `url_norm` field was also scanned separately using its exact stored values; all 36,909 are scoreable. The dictionary's description of scheme-stripped normalization differs from this local file: its `url_norm` values actually contain HTTP(S) schemes. No scheme was invented or prepended during this work, and Example 1 uses the original `url` field unchanged.
- **Label interpretation:** PhishVN's datasheet explains that its positive class includes broader anti-fraud listings, with bronze records outside its primary benchmark. The selected PhishVN example is a gold-tier benign record; the two selected phishing examples use PhiUSIIL's original labels. Dataset labels are source evidence, not a fresh investigation of current website behavior.

Every eligible record in both files was searched, without sampling or altering thresholds. In addition to PhiUSIIL's existing preprocessing, each PhishVN field was checked for nonblank URLs, supported labels, conflicting labels per ASCII-space-trimmed URL, and consistent duplicates before scoring. The search covered all PhishVN tiers and treated its two URL fields as separate passes.

| Dataset and exact URL field | Scored phishing records | Phishing: Low Risk | Phishing: Suspicious | Phishing: High Risk | Unscored phishing records |
|---|---:|---:|---:|---:|---:|
| PhiUSIIL `URL` | 100,515 | 83,689 | 16,823 | **3** | 5 |
| PhishVN `url` | 208 | 172 | 36 | **0** | 25,697 |
| PhishVN `url_norm` (separate stored-field check) | 25,905 | 22,195 | 3,710 | **0** | 0 |

The two PhishVN rows in this table are alternate field-level analyses of the same records and must not be added together. The three qualifying PhiUSIIL High Risk records are source records **51,918 (60)**, **138,406 (65)**, and **185,858 (60)**. Example 3 is the short 65-point record, so the conditional false-negative/synthetic fallback is unnecessary.

The engine retained R09-before-R10 overlap precedence. R10 was checked in all three demonstrations and did not trigger. The dashboard's existing import points to the same Phase 4D function used here.

## Reproduction and integrity

To reproduce each demonstration, locate the stated CSV source record, read its stated URL field, and pass that exact string to `detector.analyze_url()` with default arguments. Compare `risk_score`, `risk_level`, `rules_checked`, `error`, and every item in `triggered_rules`. All three selected rows were reread from the raw CSV files and rescored after the full search. The original verification checked exact input/output URL equality, labels, rule IDs, summed weights, scores, bands, and ten rules checked.

The existing Phase 4D tests passed: **21 passed**, including rule boundaries, overlap precedence, network-blocked scoring, risk bands, and CLI parity. Command:

```powershell
.\.venv\Scripts\python.exe -B -m pytest -q -p no:cacheprovider tests/test_phase4d.py
```

SHA-256 fingerprints of the inputs and scoring files used for the original November 24 scan:

| File | SHA-256 |
|---|---|
| `detector_phase4d.py` | `2da1c0279f8e9ee1abd8d623b4b19cce708feba5c7cf308721355e8b5c297443` |
| `detector.py` | `97f7b5bcaa920088e6149d293acb41018831c151868639571777d6fd9e4af9a9` |
| `url_features.py` | `104475746683fa968b4f74203957ab0912c44d4ee4ddd5122e2cb5cba4e9bc14` |
| `config.py` | `3b2673c595a1f59110d0b30db380dead58c903cfe582ff2f1cd9f02c7fb34bb7` |
| `dataset_utils.py` | `9c2e8060ee69e823a4f6155a9ec54df9a51671d79088636588203f81895a5885` |
| `datasets/raw/PhiUSIIL_Phishing_URL_Dataset.csv` | `a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6` |
| `datasets/raw/url_test.csv` | `568e788eda4bdf62531adcddd093373ef6a1e97feec1354063ae337325367b61` |

Only this requested Markdown document was added by this work. The engine, GUI, datasets, thresholds, rules, and GitHub repository were not changed.
