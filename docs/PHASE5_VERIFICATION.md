# Phase 5 final verification and GitHub readiness

**Selected engine:** Phase 4D, R01–R10. **Verification date:** November 19, 2026. The study profiles, weights, 30/60 thresholds and evaluation records retain their frozen definitions.

## Verification results

| Check | Observed result |
|---|---|
| Final entry points | Streamlit and the CLI now use the consolidated `detector.analyze_url` entry point. The live page displays “Phase 4D · Final engine · Offline analysis”. The CLI `--help` description identifies Phase 4D. The README maps every scoring script and the historical labels `baseline` and `improved` to their profiles. |
| Ten rules | Ten focused inputs passed through the final public API. Each triggered its intended single rule and returned the expected weight, nonempty explanation, matching score and band, and ten rules checked. Single-rule scores for R01–R10 were 5, 25, 10, 10, 15, 25, 20, 5, 30 and 30. The automated suite additionally covers rule overlap, the 100-point cap, threshold boundaries, IDNA, IPs and missing domain fields. |
| Valid and invalid results | CLI/API and GUI tests check JSON-compatible features and rule details. Missing schemes/hosts, unsupported schemes, invalid ports and malformed names yield unscored errors. In Chrome, submitting an invalid URL removed the previous 60-point result. |
| Offline GUI | Headless Chrome 158 loaded the local dashboard. The browser displayed 0/100 (Low Risk), 30/100 (Suspicious, R10) and 60/100 (High Risk, R01/R06/R10), matching the final API's scores, rule counts and explanations. Invalid input replaced the 60-point result with the missing-hostname error. Five Clear actions produced an empty visible field, no result or error, and the risk scale. These included clearing twice, clearing an unsubmitted edit and analyzing a new URL after clearing. Page HTTP and WebSocket traffic went only to the loopback server. The browser recorded zero external page requests. A separate Streamlit AppTest blocks external name resolution and socket connections on the Python side. |
| Environment | Windows, CPython 3.14.7. All 48 declared version pins matched the installed environment. All project Python modules imported. `pip check` reported no broken requirements. Pip parsed the requirements successfully in an offline dry run against the installed environment. |
| Full suite | **172 passed in 13.71 seconds**. Phase 4E had 170 passing tests. Phase 5 added a network-isolated GUI test and a regression that submits three different inputs across successive resets in one session. |
| Source-only distribution | **172 passed in 13.58 seconds** from a temporary copy of all 41 Git-visible project files, without raw datasets or evaluation outputs, using the same installed Python environment. This checks source completeness separately from dependency installation. |

**Browser compatibility correction.** The Streamlit test harness cleared its widget state, but the live browser retained the submitted text after Clear. A new input-widget identity on reset clears the browser's local form buffer. The live check verified that the next submission used the new value. The version caption and reset behavior are the only application changes made in Phase 5.

## Historical replay evidence

Each replay used a temporary output location. The original archives stayed in place. Hashes below identify existing prediction artifacts in the evaluation workspace.

| Study | Comparison performed | Archived prediction SHA-256 |
|---|---|---|
| Original Phase 4 | The 4,000 sampled baseline predictions, metrics, rule counts and exclusion ledger reproduced byte for byte. The held-out partition contains 800 of those records. | `88554cedc649a791c68df1b48511c0f7add3a67a718b14f9162926b25cdc82f0` |
| Phase 4B | All 72,224 baseline/4B validation profile-record pairs matched the historical archive for group, label, validity, score, band and triggered IDs. | `ed4ece1edb5dd5593bb87dae791e95ef400db22ca760f353654a902df01a9188` |
| Phase 4C | Original publisher snapshots reproduced the selected cohort, paired predictions and stratified metrics byte for byte. | `e8282d2497b9c7125954846b0e12b1f6aa359e40f99503dd05b0df4deb0c7506` |
| Phase 4D | Three-profile validation predictions reproduced byte for byte. | `1c00fb859683b4e616dac5ac1ad0c11097b3aeaf2581719d3a948e841c52146c` |
| Phase 4E | The final sample, three-profile predictions, metric tables, paired-change estimates and quality counts reproduced byte for byte. | `d83a7fc9af7864fad7ef646978566a5464b33a58f8a741141c5c8579bd37d957` |

The original Phase 4D module, `detector_phase4d.py`, had SHA-256 `2da1c0279f8e9ee1abd8d623b4b19cce708feba5c7cf308721355e8b5c297443`. The original freeze checks also passed for the code, parser, hostname dependencies and suffix snapshot. In a temporary Windows Git repository with `core.autocrlf=true`, all seven frozen Python files retained identical bytes through Git's storage and checkout filters with the project's `.gitattributes`. The requirements file uses UTF-8 and preserves all original dependency pins.

## Release inventory

| Location | Contents and intended handling |
|---|---|
| `app.py`, `.streamlit/config.toml`, `.streamlit/dashboard.css` | Final dashboard, loopback/telemetry settings and local styling. |
| `detector.py`, `config.py`, `url_features.py` | Final and historical scoring profiles, configuration, validation and offline domain extraction. |
| `evaluate.py`, `dataset_utils.py`, `evaluation_figures.py` | Baseline replay, preprocessing/grouping and plots. |
| `phase4b.py`, `phase4c*.py`, `phase4d_*.py`, `phase4e*.py` | Phase-specific discovery, publisher acquisition, frozen evaluation and reporting. Entry-point meanings are in the README. |
| `tests/` | Detector, parser, CLI, GUI and evaluation tests using local fixtures. |
| `README.md`, `PHASE4B.md` through `PHASE4E.md` | Installation, version mapping, usage, recorded methods, provenance and replay commands. |
| `docs/` | [Academic report](TECHNICAL_REPORT.md), [presentation outline](PRESENTATION_OUTLINE.md), this verification record and three original aggregate figures under `figures/`. |
| `.gitattributes`, `.gitignore`, `requirements.txt` | Checkout integrity, local exclusions and dependency installation. |
| `datasets/raw/`, `results/evaluation/` | Local data and research archives. Includes publisher sidecars, URL-bearing samples, row-level predictions and temporary/replay outputs. Excluded from Git. |

**GitHub assessment.** The working tree is ready for review. At handoff, nine tracked files had unstaged modifications and 28 files were untracked. They include required earlier-phase code, tests and reports as well as the Phase 5 documents, checkout attributes and aggregate PNGs. The index was empty of staged changes. The current committed HEAD still points to the dashboard milestone (`399d9e7`), so a checkout of that commit alone lacks the final engine.

The raw-data and evaluation directories, virtual environment, bytecode, pytest cache, local `.env` and Streamlit secrets are covered by ignore rules. No tracked paths matched the tested exclusions. A pattern scan of Git-visible text found no private-key headers, common token formats or literal passwords/API keys under the checked patterns. Such a scan cannot certify the absence of all secrets. The three documentation PNGs contain aggregate evaluation plots only. The source-only copy can run the detector and tests, while exact external replay requires independently retained, appropriately licensed snapshots. Downloading a live feed will yield different records. [Replay instructions](../README.md#engine-versions-and-evaluation-replay)
