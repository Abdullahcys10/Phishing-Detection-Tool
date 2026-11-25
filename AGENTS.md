# Agent instructions

## Project purpose

This repository is an explainable, URL-only phishing-risk detector. The user-facing application is a local Streamlit dashboard, and the detector is deliberately offline: it parses submitted URL text and applies deterministic heuristics. It does not fetch URLs, resolve DNS, follow redirects, inspect page content, or query reputation services.

## Repository map

- `app.py` is the Streamlit entry point. Keep UI behavior and presentation here; do not duplicate detection logic in the UI.
- `detector_phase4d.py` is the current production engine and CLI. It exposes `analyze_url()` and the final R01–R10 profile.
- `detector.py` contains the historical baseline and Phase 4B R01–R09 pipeline. Preserve it for historical comparisons.
- `url_features.py` owns URL validation, normalization, suffix-based domain parsing, and feature extraction. Reuse it rather than adding ad-hoc URL parsing.
- `config.py` owns rule weights, thresholds, keywords, and reference brand domains.
- `dataset_utils.py` owns PhiUSIIL loading, exclusion auditing, URL grouping, deterministic partitioning, and sampling.
- `evaluate.py` and `phase4*.py` are research/evaluation scripts; they are not the live dashboard path.
- `tests/` contains the regression suite for parsing, rules, the CLI, evaluation, and Streamlit AppTest behavior.
- `docs/`, `PHASE4*.md`, and `README.md` document methodology and frozen results. Update the relevant documentation when behavior or reported measurements change.

## Working rules

- Preserve the offline boundary. Do not add network, DNS, URL-fetching, redirect-following, or external reputation calls to the detector or dashboard.
- Treat `detector_phase4d.analyze_url()` as the canonical production API. Keep its JSON-serializable result schema stable unless the task explicitly requires a versioned change.
- Keep parsing in `url_features.py`, configuration in `config.py`, scoring in the detector modules, and rendering in `app.py`.
- Rule weights are added once per rule and capped at 100. Preserve the R09-before-R10 precedence for overlapping registrable-label patterns.
- Maintain validation behavior: accepted inputs require an explicit `http://` or `https://` scheme; invalid input returns an error with null score/classification rather than raising through the UI.
- Keep URL values and query values rendered as literal text. Do not introduce HTML interpretation or unsafe interpolation in the dashboard.
- Do not silently change historical profiles, seeds, thresholds, sample sizes, or frozen evaluation inputs. If an evaluation definition changes, update the corresponding phase report and tests.
- The PhiUSIIL source label convention is inverted relative to common binary conventions: `label == 0` is phishing and `label == 1` is legitimate. Preserve this in preprocessing, metrics, and documentation.
- `datasets/raw/` is source evidence and must be treated as immutable. Do not edit, reformat, overwrite, or commit generated files there. Put transformations and generated outputs in a separate destination under `results/` or an explicitly requested directory.
- The large `datasets/raw/PhiUSIIL_Phishing_URL_Dataset.csv` is used by evaluation, but tests should use small synthetic fixtures and must not require the full CSV.
- Evaluation must remain reproducible: preserve the documented seed, group URLs before sampling, use the bundled suffix snapshot, record hashes/provenance, and avoid network downloads during replay.
- Do not commit `.venv/`, caches, secrets, raw datasets, or generated evaluation output. Follow `.gitignore` and inspect `git status` before handing off.

## Validation

Use the repository’s pinned virtual environment from PowerShell:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

For a focused change, run the affected test file first, for example:

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests\test_detector.py
```

For dashboard changes, include `tests\test_app.py`. For parser changes, include `tests\test_url_features.py`. For evaluation or dataset preprocessing changes, include `tests\test_evaluate.py` and the relevant `tests\test_phase4*.py` files.

Manual entry points:

```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py
.\.venv\Scripts\python.exe detector_phase4d.py "https://example.com/"
```

The CLI should emit JSON and exit with status 0 for a valid URL at any risk level, or status 2 for validation errors. Do not use the live app or CLI as a substitute for regression tests.

## Change workflow

1. Read the relevant module, tests, and documentation before editing.
2. Make the smallest change that preserves the architecture and public result schema.
3. Add or update regression tests for behavior changes, including benign cases that should not trigger a new heuristic.
4. Run focused tests, then the full suite when practical.
5. Review generated files and `git diff`; report any test limitations, data requirements, or changes to evaluation semantics.

## Safety and interpretation

The score is an uncalibrated heuristic index, not proof that a URL is malicious. Preserve explanations and rule IDs in user-facing results. Avoid claims of general accuracy beyond the documented cohorts, thresholds, and limitations. Treat URL strings and datasets as untrusted input; never execute or visit values from them.
