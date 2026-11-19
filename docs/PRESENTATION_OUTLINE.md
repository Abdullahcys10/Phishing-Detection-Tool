# CYS 502 presentation outline

**Python-Based Phishing URL Detection Tool · 13 minutes 30 seconds, including a 1 minute 45 second demonstration**

| Time | Slide | Speaking notes and visual |
|---|---|---|
| 0:00–0:45 | 1. Can a link be assessed before it is opened? | Present the project objective and the decision to use Phase 4D. The user receives a risk band and specific reasons using only the text they supply. Frame the evaluation question as extra detections versus extra false alarms. |
| 0:45–1:45 | 2. Architecture | Use the flow diagram in the technical report, section 4. Trace the CLI and Streamlit into the same Python function. Identify the offline suffix list. Explain why the final dashboard uses only the ten rules. In Phases 4F and 4G the experimental PhishTank lookup added zero detections to Phase 4D on the tested cohorts. |
| 1:45–2:50 | 3. What happens to one URL? | Trace validation, hostname normalization, domain extraction, rule evaluation, score cap and classification. Show the three ranges (0–29, 30–59, 60–100). Point out where invalid input exits without a score. |
| 2:50–4:05 | 4. What the ten rules observe | R01–R03 cover protocol, IP and length. R04–R08 cover tokens, depth, characters, brands and internationalization. R09–R10 examine registrable-label structure. Use the two domain rules as worked examples and explain why an R09 match suppresses R10. |
| 4:05–5:50 | 5. Streamlit demonstration | Follow the three submissions below. Show the Phase 4D label, explanations and expand/collapse details. End with the invalid-input transition and Clear. |
| 5:50–7:00 | 6. How the data were prepared | Show the original 800-URL PhiUSIIL held-out test and the 36,112-URL grouped development validation on separate rows. Then introduce the 4C and 4E external cohorts. Keep the 349 legitimate challenge URLs outside the 4E primary count. Explain group exclusion using two URLs on the same registrable domain. Phishing is the positive class even though PhiUSIIL uses label 0. |
| 7:00–7:55 | 7. The baseline missed most phishing | Show Figure A. Read the missed count first: 397 of 400. Three true positives and zero false positives yielded 100% precision and 0.75% recall. Of the misses, 199 scored zero and 179 triggered HTTP alone. |
| 7:55–9:05 | 8. What changed during development? | On the **same grouped validation set**, show rows for baseline, 4B and 4D. Recall was 0.88%, 13.97% and 18.04%. FPR was 0.00%, 0.65% and 0.73%. R10 added 596 detections and 17 false positives. A looser candidate shared one sequence across 764 of 820 extra matches, so it was rejected. |
| 9:05–9:55 | 9. First external check | Show Figure B. Explain how scores moved under Phase 4B on PhishTank and MedlinePlus. At ≥30 it detected 304 of 1,000 phishing URLs with six false positives among 1,000 legitimate links. Phase 4D did not participate in this study. |
| 9:55–11:25 | 10. Final independent comparison | Show Figure C, starting with the top middle and right panels. On identical records Phase 4B found 153 and Phase 4D found 161 of 260 phishing URLs. Both flagged two of 1,000 legitimate URLs. The eight additional detections spanned eight groups. Point to the bottom row: every profile flagged zero at ≥60. |
| 11:25–12:45 | 11. What the headline leaves out | State 99 phishing URLs were missed at ≥30. All eight gains were on root paths. The separate 349-URL legitimate challenge added one false positive for Phase 4D. The OpenPhish revision predates the freeze. Distinguish unseen groups from attacks first observed after the freeze. |
| 12:45–13:30 | 12. Conclusion | Phase 4D is the final academic prototype. Its evidence is explainable, its historical comparisons are reproducible, and Low Risk can still include phishing. Close with the next evaluation need: a prospective, multi-publisher cohort and stronger legitimate numeric-domain controls. |

## Dashboard demonstration

Start the local server from the repository root before the presentation. Type the illustrative strings only in the dashboard’s **URL to analyze** field. The demonstration requires no feed download.

```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py
```

| Time within demo | Action | Expected screen and point to make |
|---|---|---|
| 0:00–0:25 | Submit `https://example.org/help` | **0/100 · Low Risk**. Show the notice that Low Risk can still be unsafe. |
| 0:25–1:15 | Submit `http://name@a1b2.org/` | **60/100 · High Risk**. HTTP adds 5, user information in the authority adds 25, and three adjacent letter/digit transitions add 30. Expand details and distinguish the actual hostname from the text before the at sign. |
| 1:15–1:45 | Replace it with `https://`, submit, then select **Clear** | The missing hostname produces an error. The previous 60-point result disappears. Clear returns the form to its initial state. |

If the projector or browser prevents a live demo, use the same Phase 4D CLI and strings. A rule explanation and exact score are sufficient to make the demonstration point. The illustrative inputs are separate from the study data.

## Existing figures to include

| Figure | Use | What the audience can read from it |
|---|---|---|
| [A. Baseline held-out confusion matrix](figures/phase4-baseline-confusion.png) | Slide 7 | Counts make the recall problem visible despite perfect precision. The lower-left cell is 397, on the original balanced 800-record test. |
| [B. Phase 4C score distributions by source](figures/phase4c-score-distributions.png) | Slide 9 | The same phishing and legitimate records were scored under both profiles. The horizontal axis is heuristic points and the vertical axis is percentage within the source. |
| [C. Phase 4E confusion matrices](figures/phase4e-confusion-matrices.png) | Slide 10 | Compare Phase 4B and Phase 4D across the ≥30 row, then inspect the ≥60 row. Use counts to show precisely where the eight extra detections came from. |

These three figures are byte-for-byte copies of the archived aggregate plots. On slide 8, use the table from section 11 of the report so that the development comparison stays visually distinct from the external matrices. [Technical report draft](TECHNICAL_REPORT.md)
