# Python-Based Phishing URL Detection Tool

This CYS 502 Network Security project uses ten URL heuristics to produce an explainable risk score. The Streamlit dashboard and Phase 4D command-line interface use the same offline engine and bundled Public Suffix List snapshot. The original eight-rule and Phase 4B nine-rule profiles are available for research comparisons.

**Final engine: Phase 4D.** On the Phase 4E primary sample (260 phishing and 1,000 legitimate URLs), it detected 161 phishing URLs and flagged two legitimate URLs at ≥30. Recall was 61.92%, precision 98.77%, F1 76.12% and accuracy 91.98%. The report explains the sample composition and the 99 missed phishing URLs. [Technical report draft](docs/TECHNICAL_REPORT.md) · [13½-minute presentation outline](docs/PRESENTATION_OUTLINE.md) · [Final verification and repository inventory](docs/PHASE5_VERIFICATION.md)

Phase 4B adds one configurable domain-label rule. The research report includes the grouped development validation, candidate comparisons, error analysis, and instructions for testing a new corpus. [Phase 4B report](PHASE4B.md)

Phase 4C independently evaluated both frozen profiles on 1,000 verified PhishTank URLs and 1,000 editorially selected MedlinePlus URLs. At score ≥30, the improved profile detected 304 phishing URLs with six false positives. The report includes source provenance, domain exclusions, both thresholds, comparison charts and offline replay instructions. [Phase 4C evaluation](PHASE4C.md)

Phase 4D tests additional registrable-label patterns. On grouped PhiUSIIL development validation it detected 596 more phishing URLs than Phase 4B and flagged 17 additional legitimate URLs at score ≥30. [Phase 4D measurements and replay](PHASE4D.md)

Phase 4E compared the frozen engines on 260 independent OpenPhish URLs and 1,000 vetted service-directory and browser-search URLs. At ≥30, Phase 4D detected eight more phishing URLs and produced the same two primary false positives as Phase 4B. It added one false positive in a separate legitimate challenge sample. The phishing feed publication preceded the model freeze. [Final independent evaluation, charts and collection limits](PHASE4E.md)

The final application uses Phase 4D alone. In Phases 4F and 4G, an experimental PhishTank lookup added zero detections in the tested cohorts, so the project retired the integration. [Historical results and archive inventory](PHASE4F.md)

## Installation

Prerequisites are Python 3.14 with `venv` and pip, and a local browser for the dashboard. The verified environment used CPython 3.14.7 on Windows. Run the following commands in PowerShell from the project directory. Installing dependencies needs access to the packages. The installed detector, dashboard and automated tests work without downloading study data.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

The pinned requirements include Streamlit for the dashboard, `idna` and `tldextract` for the engine, and `pytest` for the test suite.

## Streamlit dashboard

From the project directory, run the following command in PowerShell.

```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py
```

Open the local address printed by Streamlit, normally `http://127.0.0.1:8501`. Enter an explicit HTTP or HTTPS URL and select **Analyze URL**. The result includes the score, risk classification, and explanations for the triggered rules. Expand **Detailed analysis** to inspect the parsed host, path, and query parameters. Select **Clear** to reset the input and the current results or error.

The dashboard listens on loopback by default. Streamlit usage statistics are disabled. The app renders URL and query values as literal text and analyzes them offline. Even a Low Risk URL can be unsafe.

## Command-line and Python usage

Pass a quoted URL with an explicit `http://` or `https://` scheme to print the analysis as JSON.

```powershell
.\.venv\Scripts\python.exe detector.py "http://verify.example.com/account/login"
```

The example scores 15 points (5 for HTTP and 10 for keywords) and returns `Low Risk`. The CLI exits with status `0` for a valid URL at any risk level and `2` for a validation error.

```python
from detector import analyze_url

result = analyze_url("https://www.example.com/help?lang=en&lang=fr")
if result["error"] is None:
    print(result["risk_score"], result["risk_level"])
    for rule in result["triggered_rules"]:
        print(rule["rule_id"], rule["explanation"])
else:
    print(result["error"])
```

`analyze_url()` returns a JSON-serializable dictionary with the normalized hostname, registered domain, subdomain, top-level domain, raw path and query, decoded query pairs, URL length, and risk results. Query pairs preserve duplicates, blanks, and order. Hostnames use ASCII and IPv6 literals use compressed notation. The URL length counts characters after trimming surrounding spaces and includes the query and fragment. The result includes the submitted URL and its query values.

A valid URL has `error` set to `null` in JSON and `rules_checked` set to `10` for Phase 4D. The historical profiles report 8 or 9. An invalid URL has a validation message, `null` score and level, zero rules checked, and an empty list of triggered rules. For `example.co.uk`, the registered domain is `example.co.uk` and the TLD is `uk`. For a name under `.example`, `.test`, `.invalid`, or `.localhost`, `tld` identifies the reserved suffix and `registered_domain` is `null`. Both fields are `null` for IP addresses, unlisted suffixes, and single-label local hosts.

## Engine architecture

- `url_features.py` validates the scheme, authority, hostname, and port, then extracts normalized features. Domain extraction uses the bundled suffix snapshot with private suffix entries, so hosting tenants are treated as separate domains. When a multi-label hostname has no suffix match, keyword and depth checks treat the final label as the suffix and the preceding label as the domain label.
- `detector.py` provides the final R01–R10 CLI and `analyze_url(url)` API with optional `settings=SequenceSettings(...)`. The same scoring pipeline serves `analyze_url_phase4b()` and `analyze_url_baseline()` for historical replay.
- `config.py` holds rule weights, thresholds, R10 defaults, keywords, and brand reference domains.
- `app.py` calls `analyze_url()` and presents the result with Streamlit widgets. The local theme and styles are in `.streamlit/`.

## Detection rules

| ID | Rule | Weight | Triggers when |
| --- | --- | ---: | --- |
| R01 | HTTP Usage | 5 | The URL uses HTTP. |
| R02 | IP-Based Hostname | 25 | The host is a literal IPv4 or IPv6 address. |
| R03 | Unusual URL Length | 10 | The URL exceeds 120 characters. |
| R04 | Suspicious Keywords | 10 | A configured word appears in a hostname label outside the public suffix, or at least two distinct words appear in the decoded path. Query terms are ignored. |
| R05 | Excessive Subdomains | 15 | The host has more than three subdomain labels. |
| R06 | Suspicious URL Characters | 25 | The authority has user information before `@`, the path has a backslash or encoded separator or control character, or the path or query contains a malformed percent escape. |
| R07 | Possible Brand Impersonation | 20 | A whole or hyphen-delimited brand token appears in the registrable label outside that brand's configured reference domains, or in the label directly before a recognized reserved suffix. |
| R08 | Internationalized Domain | 5 | The hostname uses Unicode or Punycode. |
| R09 | Unusual Domain Label Structure | 30 | A registrable label has at least 16 characters and two hyphens, or mixes letters with at least four digits covering at least 25% of the label. Punycode labels are excluded. |
| R10 | Unusual Domain Label Sequences | 30 | The ASCII registrable label is entirely numeric with ≥6 digits, switches between adjacent letters and digits ≥3 times, or contains ≥7 consecutive consonants (excluding y). An R09 match takes precedence. |

R04 starts with `verify`, `account`, `password`, `login`, and `update`. R07 starts with reference domains for Apple, Google, Microsoft, and PayPal. R01 and R08 carry low weights because HTTP and internationalized domains both have legitimate uses.

## Risk scoring

Triggered weights are added once per rule and the total is capped at 100. The score is an uncalibrated heuristic index.

| Score | Classification |
| --- | --- |
| 0–29 | Low Risk |
| 30–59 | Suspicious |
| 60–100 | High Risk |

A brand match alone contributes 20 points and falls in the Low Risk band. Treat the triggered indicators and the score as input to review. Assessing false-negative and false-positive rates requires labeled data and a defined score cutoff.

## Tests

The full suite includes Phase 4 tests for preprocessing, grouped sampling, metric calculations, and figure export. Dataset fixtures in the tests are synthetic. Reported baseline metrics come from the UCI CSV.

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

This runs `tests/` only. Run the archived Phase 4H tests separately, in a workspace that has the local evaluation archive:

```powershell
.\.venv\Scripts\python.exe -B -m pytest -q -p no:cacheprovider results\evaluation\phase4h\test_reproduce.py
```

The suite checks parsing, each rule, benign keyword and encoding patterns, combined scores, classification boundaries, and CLI output. It verifies that a fresh process can parse a domain with DNS and network calls blocked and suffix caching disabled. The Streamlit AppTest tests exercise form submission, engine integration, result rendering, errors, and reset.

## Known limitations

- The engine sees only the submitted URL text. Redirects, page content, site reputation, and DNS are outside its scope.
- Legitimate URLs can trigger multiple rules. Phishing URLs can also use HTTPS and ordinary-looking domains and paths. Phase 4 measures the original weights and cutoffs on one labeled corpus.
- Brand matching covers only configured tokens and reference domains. Misspellings, concatenated tokens, Unicode lookalikes, brand references confined to subdomains, and arbitrary unlisted suffixes can escape the brand rule.
- Domain boundaries depend on the bundled snapshot and can age. URL parsing intentionally rejects ambiguous or unsupported host forms such as legacy numeric IPv4 spellings and scoped IPv6 addresses. Different clients may interpret some accepted paths differently.
- The final external phishing examples came from one OpenPhish revision published before the engine freeze. At ≥60 every evaluated profile flagged zero primary Phase 4E URLs. Precision and accuracy depend on the study prevalence.

## Engine versions and evaluation replay

| Entry point | Profile used | Interpretation |
|---|---|---|
| `app.py`, `detector.py` CLI / `detector.analyze_url()` | Final Phase 4D, R01–R10 | The GUI shows the version above the title. Run `python detector.py --help` for CLI identification. |
| `detector.analyze_url_phase4b()`, `detector.analyze_url_baseline()` | Phase 4B (R01–R09) and original baseline (R01–R08) | Historical Python entry points. |
| `evaluate.py` | Original baseline, R01–R08 | Phase 4 PhiUSIIL evaluation. |
| `phase4b.py`, `phase4c.py` | Baseline and Phase 4B | The historical paired reports call them `baseline` and `improved`. In those reports `improved` means **4B**. The 4B exploration stage also screens research candidates. |
| `phase4d_explore.py`, `phase4d_validate.py` | 4B-based candidate screen, then baseline / 4B / 4D comparison | Original development groups only. |
| `phase4e.py` | Baseline / 4B / 4D | Final offline comparison, with separate primary and challenge results. |

The original PhiUSIIL CSV is required for group screening and the baseline. Exact 4C/4E replay also requires the dated publisher archives **and their metadata sidecars** under `datasets/raw/`. The release-ready documentation includes aggregate figures. Raw archives, row-level results and generated run directories remain local. Links into `results/evaluation/` in the research logs resolve in the evaluation workspace. A fresh feed download creates a different evaluation corpus.

The following commands replay the principal comparisons using the project's existing inputs. Run the Phase 4B validation command **in a fresh checkout** to create its archive when absent. In this workspace the archive is already present. Use fresh destination names for repeat runs.

```powershell
.\.venv\Scripts\python.exe evaluate.py --output-dir results/evaluation/replay-baseline
# Fresh checkout with the original PhiUSIIL CSV, when the 4B validation archive is absent
if (-not (Test-Path results/evaluation/phase4b/validation/paired_records.csv)) {
    .\.venv\Scripts\python.exe phase4b.py validation
}
# Rebuild 4D discovery measurements into a new directory, then validate against that 4B archive
.\.venv\Scripts\python.exe phase4d_explore.py --output results/evaluation/replay-4d-discovery
.\.venv\Scripts\python.exe phase4d_validate.py --discovery results/evaluation/replay-4d-discovery --output results/evaluation/replay-4d-validation
# With the original dated source snapshots available locally
.\.venv\Scripts\python.exe phase4c.py datasets/raw/phase4c/20261119T064455Z --output results/evaluation/replay-4c
.\.venv\Scripts\python.exe phase4e.py datasets/raw/phase4e/20261119T110116Z --output results/evaluation/replay-4e
```

Phase 4C used PhishTank and resources selected by MedlinePlus.gov. Phase 4E used OpenPhish, JustDeleteMe, data sourced from 2FA Directory by 2factorauth, and Mozilla Firefox search destinations. Its fresh PhishTank snapshot contributed zero qualifying records. The phase reports document capture dates, source terms, filters, exact snapshot hashes and collectors. [Phase 4C provenance](PHASE4C.md) · [Phase 4E provenance](PHASE4E.md)

## Phase 4 dataset evaluation

**Dataset citation.** Prasad, A. and Chandra, S. (2024). *PhiUSIIL Phishing URL (Website)*. UCI Machine Learning Repository, dataset 967, CC BY 4.0. The original `label` column uses **0 for phishing** and **1 for legitimate**. [UCI dataset, label definitions and download](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset)

Extract `PhiUSIIL_Phishing_URL_Dataset.csv` from the official download into `datasets/raw/`. Install the pinned requirements as described above. From the project directory, run the baseline in PowerShell.

```powershell
.\.venv\Scripts\python.exe evaluate.py
```

The original baseline archive is in `results/evaluation/sample-2000-seed-42/`. Replays use the eight-rule baseline, seed 42 and 2,000 examples per class, and write under `results/evaluation/baseline-replays/`. For subsequent exploratory work, use the development-only command. Use the full command to score every eligible record at the same fixed cutoffs.

```powershell
.\.venv\Scripts\python.exe evaluate.py --development-only
.\.venv\Scripts\python.exe evaluate.py --full
```

`--dataset`, `--per-class`, `--seed`, and `--output-dir` override the defaults. Sample, development-only, and full runs use separate default output folders. A repeat run with identical options refreshes that run's artifacts. Preserve the seed to preserve partition membership.

### Preprocessing and split

1. Inspect the CSV header and read only `URL` and `label` as strings. Count the original class labels before exclusions. Missing-value counts cover blank and whitespace-only cells. The exclusion ledger assigns each removed record one reason, prioritizing a missing URL, then a missing or unsupported label.
2. Group the remaining rows by URL text after trimming surrounding ASCII spaces, as the engine does. Remove every row in a group with both valid labels. Keep the first occurrence of consistent duplicates. Preserve distinctions in scheme, path, query, and case. The source record number starts at 1 after the header.
3. Parse eligible URLs offline to check validation and obtain group identities. Use the registrable domain from the engine's bundled suffix snapshot, including private hosting boundaries. Fall back to the normalized hostname for IPs and hosts without a recognized domain. Rejected URLs receive a group keyed by their trimmed input text. They remain eligible for sampling.
4. Assign groups before sampling. Hash the seed, a null separator, and the group key with SHA-256. The lowest fifth of the 64-bit hash prefix is the test partition. This targets an 80/20 split across groups. Full-dataset row proportions depend on group size. A given group stays in the same partition across sample and full runs with the same seed.
5. Within each partition and class, sort by source record and sample without replacement with the fixed pandas random state. The default selects 1,600 development and 400 test records per class. Only selected URLs are passed to `analyze_url()`, with their original text as its sole input. Development-only runs perform no scoring on test URLs.

### Metrics and outputs

The baseline fixes both cutoffs before looking at scores. A score of at least 30 flags **Suspicious** and **High Risk** URLs. The secondary cutoff of 60 flags only **High Risk** URLs. Each is an operating threshold on a heuristic score. No fitting or calibration occurs.

Phishing is the positive class. TP and FN count flagged and missed phishing records. FP and TN count flagged and unflagged legitimate records. Within each partition, **coverage** divides successfully scored records by all selected records. **Classification metrics** include only successfully scored records. Matrices have actual classes in rows and predictions in columns, ordered legitimate/unflagged first and phishing/flagged second.

| Metric | Definition |
| --- | --- |
| Accuracy | (TP + TN) / scored records |
| Precision | TP / (TP + FP) |
| Recall | TP / (TP + FN) |
| F1 | 2TP / (2TP + FP + FN) |
| False-positive rate | FP / (TN + FP) |
| False-negative rate | FN / (TP + FN) |

A zero denominator produces `null` in JSON, a blank CSV field, and “undefined” in the report.

| Artifact | Contents |
| --- | --- |
| `report.md` | Coverage, both operating points, error patterns, and examples by source record number |
| `summary.json` | Quality counts, eligible and selected population sizes, metrics, confusion matrices, input and source hashes, dependency versions, and seed |
| `predictions.jsonl` | One record per selected URL with source record, group hash, partition, original label, validity, error, score, risk level, rule IDs, and both binary predictions |
| `removed_records.csv`, `validation_rejections.csv` | Preprocessing exclusions and parser failures across the entire eligible pool, respectively |
| `metrics.csv`, `rule_counts.csv` | Metrics by partition and threshold, and rule frequencies by partition and actual class |
| Four PNG figures | Primary confusion matrix, score distribution, risk classifications, and rule frequencies for the test partition (development for a development-only run) |

**Seed 42 baseline.** The 800 held-out URLs all received scores. At cutoff 30 the engine flagged 3 of 400 phishing URLs and 0 of 400 legitimate URLs. Recall was 0.75%. At cutoff 60 it flagged zero URLs. The balanced sample and this dataset's URL collection limit generalization. Precision at cutoff 30 rests on just three flagged examples. Use development data for follow-up analysis and obtain a fresh holdout for independent confirmation if these test results guide changes.
