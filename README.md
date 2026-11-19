# Python-Based Phishing URL Detection Tool

This CYS 502 Network Security project uses eight URL heuristics to produce an explainable risk score. The Streamlit dashboard and command-line interface use the same offline engine and bundled Public Suffix List snapshot.

## Installation

The project uses Python 3.14. The commands below are for PowerShell and assume you are in the project directory. If `.venv` already has the project dependencies, proceed to usage.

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

Open the local address printed by Streamlit, normally `http://127.0.0.1:8501`. Enter an explicit HTTP or HTTPS URL and select **Analyze URL**. The result includes the score, risk classification, and explanations for the triggered rules. Expand **Detailed analysis** to inspect the parsed host, path, and query parameters. Select **Clear** to reset the input and the current result or error.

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

A valid URL has `error` set to `null` in JSON and `rules_checked` set to `8`. An invalid URL has a validation message, `null` score and level, zero rules checked, and an empty list of triggered rules. For `example.co.uk`, the registered domain is `example.co.uk` and the TLD is `uk`. For a name under `.example`, `.test`, `.invalid`, or `.localhost`, `tld` identifies the reserved suffix and `registered_domain` is `null`. Both fields are `null` for IP addresses, unlisted suffixes, and single-label local hosts.

## Engine architecture

- `url_features.py` validates the scheme, authority, hostname, and port, then extracts normalized features. Domain extraction uses the bundled suffix snapshot with private suffix entries, so hosting tenants are treated as separate domains. When a multi-label hostname has no suffix match, keyword and depth checks treat the final label as the suffix and the preceding label as the domain label.
- `detector.py` runs a separate function for each rule. Each triggered rule returns its ID, name, weight, and explanation. `analyze_url()` assembles the result for the dashboard, CLI, and Python callers.
- `config.py` holds rule weights, thresholds, keywords, and brand reference domains.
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

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

The suite checks parsing, each rule, benign keyword and encoding patterns, combined scores, classification boundaries, and CLI output. It verifies that a fresh process can parse a domain with DNS and network calls blocked and suffix caching disabled. The Streamlit AppTest tests exercise form submission, engine integration, result rendering, errors, and reset.

## Known limitations

- The engine sees only the submitted URL text. Redirects, page content, site reputation, and DNS are outside its scope.
- Legitimate URLs can trigger multiple rules. Phishing URLs can also use HTTPS and ordinary-looking domains and paths. The weights and cutoffs await evaluation on labeled data, so every score requires context.
- Brand matching covers only configured tokens and reference domains. Misspellings, concatenated tokens, Unicode lookalikes, brand references confined to subdomains, and arbitrary unlisted suffixes can escape the brand rule.
- Domain boundaries depend on the bundled snapshot and can age. URL parsing intentionally rejects ambiguous or unsupported host forms such as legacy numeric IPv4 spellings and scoped IPv6 addresses. Different clients may interpret some accepted paths differently.
