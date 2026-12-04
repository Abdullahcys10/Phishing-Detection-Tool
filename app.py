"""Streamlit dashboard for the offline phishing URL detector."""

import json
from pathlib import Path
from typing import Literal

import streamlit as st

from config import HIGH_RISK_SCORE_THRESHOLD, MAX_RISK_SCORE, SUSPICIOUS_SCORE_THRESHOLD
from detector import URLAnalysis, analyze_url


_TITLE = "Phishing URL Detection Tool"
_STYLESHEET = Path(__file__).with_name(".streamlit") / "dashboard.css"
_RISK_COLORS: dict[str, Literal["green", "orange", "red"]] = {
    "Low Risk": "green",
    "Suspicious": "orange",
    "High Risk": "red",
}
_LOW_RISK_NOTE = (
    "Low Risk does not mean the website is safe. It means few warning signs were found in the URL text."
)
_FLAGGED_NOTE = "The score counts warning signs in the URL text. It does not prove the website is malicious."


def _clear() -> None:
    # A new widget identity also clears the browser's form-local text buffer.
    st.session_state["input_revision"] = st.session_state.get("input_revision", 0) + 1
    st.session_state.pop("analysis", None)


def _show_risk_scale() -> None:
    bands = (
        ("Low Risk", 0, SUSPICIOUS_SCORE_THRESHOLD - 1),
        ("Suspicious", SUSPICIOUS_SCORE_THRESHOLD, HIGH_RISK_SCORE_THRESHOLD - 1),
        ("High Risk", HIGH_RISK_SCORE_THRESHOLD, MAX_RISK_SCORE),
    )
    with st.container(border=True, key="risk-scale"):
        st.subheader("Risk scale")
        columns = st.columns(3)
        for column, (level, minimum, maximum) in zip(columns, bands):
            with column:
                st.badge(level, color=_RISK_COLORS[level])
                st.text(f"{minimum}–{maximum} points")
        st.caption(_LOW_RISK_NOTE)


def _reveal(text: str) -> str:
    """Show invisible characters, such as text-direction controls, as codes like [U+202E]."""
    return "".join(char if char.isprintable() else f"[U+{ord(char):04X}]" for char in text)


def _show_field(label: str, value: str | int | None) -> None:
    st.markdown(f"**{label}**")
    st.text("—" if value is None or value == "" else _reveal(str(value)), width="stretch")


def _show_details(result: URLAnalysis) -> None:
    with st.expander("Detailed analysis"):
        first, second = st.columns(2)
        with first:
            _show_field("Protocol", (result["scheme"] or "").upper())
            _show_field("Hostname", result["hostname"])
            _show_field("Registered domain", result["registered_domain"])
        with second:
            _show_field("Subdomain", result["subdomain"])
            _show_field("TLD", result["tld"])
            _show_field("URL length", result["url_length"])
        _show_field("Path", result["path"])
        st.markdown("**Query parameters**")
        if result["query_parameters"]:
            # Quote and escape decoded values while preserving order and duplicates.
            pairs = "\n".join(
                f"{json.dumps(name)} = {json.dumps(value)}"
                for name, value in result["query_parameters"]
            )
            st.code(pairs, language=None, wrap_lines=True)
        else:
            st.text("No query parameters.")


def _show_analysis(result: URLAnalysis) -> None:
    if result["error"] is not None:
        st.error(result["error"])
        return

    score, level = result["risk_score"], result["risk_level"]
    if score is None or level is None:
        st.error("The analysis returned no risk score. Submit the URL again to retry.")
        return

    rules = result["triggered_rules"]
    color = _RISK_COLORS[level]
    with st.container(border=True, key=f"result-{color}"):
        st.subheader("Analysis result")
        st.markdown("**Submitted URL**")
        url = result["url"] or ""
        shown_url = _reveal(url)
        st.code(shown_url, language=None, wrap_lines=True)
        if shown_url != url:
            st.warning("This URL contains invisible characters, shown here as [U+…] codes. "
                       "The original URL was scored unchanged.")
        score_column, level_column, rules_column = st.columns(3)
        score_column.metric("Risk score", f"{score}/{MAX_RISK_SCORE}")
        with level_column:
            st.markdown("Risk classification")
            st.badge(level, color=color)
        rules_column.metric("Triggered rules", len(rules))
        st.progress(score)
        if level == "Low Risk":
            st.info(_LOW_RISK_NOTE)
        else:
            st.caption(_FLAGGED_NOTE)

    if rules:
        st.subheader("Triggered rules")
        for rule in rules:
            with st.container(border=True, key=f"rule-{rule['rule_id']}"):
                with st.container(horizontal=True, vertical_alignment="center"):
                    st.text(f"{rule['rule_id']} · {rule['name']}")
                    st.badge(f"+{rule['weight']} points", color="blue")
                st.text(rule["explanation"], width="stretch")
    else:
        st.caption("No rules triggered.")

    _show_details(result)


def main() -> None:
    st.set_page_config(page_title=_TITLE, layout="wide")
    st.html(_STYLESHEET)

    with st.container(key="intro"):
        st.caption("Phase 4D · Final engine · Offline analysis")
        st.title(_TITLE, anchor=False)
        st.markdown("Check a URL for phishing indicators with explainable, rule-based analysis.")

    with st.container(border=True, key="url-card"):
        with st.form("url-analysis", border=False):
            url = st.text_input(
                "URL to analyze",
                key=f"url_input_{st.session_state.get('input_revision', 0)}",
                placeholder="https://example.com/path",
                autocomplete="off",
            )
            with st.container(horizontal=True):
                submitted = st.form_submit_button("Analyze URL", type="primary")
                st.form_submit_button("Clear", on_click=_clear)

    if submitted:
        st.session_state["analysis"] = analyze_url(url)

    result = st.session_state.get("analysis")
    if result is None:
        _show_risk_scale()
    else:
        _show_analysis(result)


if __name__ == "__main__":
    main()
