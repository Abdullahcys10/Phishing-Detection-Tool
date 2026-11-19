from pathlib import Path
from unittest.mock import Mock

import pytest
from streamlit.testing.v1 import AppTest

import config
import detector


@pytest.fixture
def dashboard():
    app_path = Path(__file__).resolve().parents[1] / "app.py"
    app = AppTest.from_file(str(app_path)).run()
    assert not app.exception
    return app


def _click(app, label):
    button = next(button for button in app.button if button.label == label)
    button.click().run()
    assert not app.exception


def _submit(app, url):
    app.text_input(key="url_input").input(url)
    _click(app, "Analyze URL")


def test_dashboard_starts_with_a_url_form_and_no_analysis(dashboard):
    assert dashboard.title[0].value == "Phishing URL Detection Tool"
    assert dashboard.text_input(key="url_input").value == ""
    assert [button.label for button in dashboard.button] == ["Analyze URL", "Clear"]
    assert not dashboard.metric
    assert not dashboard.error


@pytest.mark.parametrize(
    ("url", "color"),
    [
        ("https://example.com/", "green"),
        ("http://paypal-login-verify.example/account/password", "orange"),
        ("http://example.org@192.0.2.1/verify/account", "red"),
    ],
)
def test_dashboard_renders_the_existing_engine_result(dashboard, monkeypatch, url, color):
    expected = detector.analyze_url(url)
    analyze = Mock(wraps=detector.analyze_url)
    monkeypatch.setattr(detector, "analyze_url", analyze)

    _submit(dashboard, url)

    analyze.assert_called_once_with(url)
    assert dashboard.code[0].value == expected["url"]
    assert {metric.label: metric.value for metric in dashboard.metric} == {
        "Risk score": f"{expected['risk_score']}/100",
        "Triggered rules": str(len(expected["triggered_rules"])),
    }
    assert dashboard.get("progress")[0].value == expected["risk_score"]
    markdown = [element.value for element in dashboard.markdown]
    assert f":{color}-badge[{expected['risk_level']}]" in markdown
    assert any(caption.value == "Even a Low Risk URL can be unsafe." for caption in dashboard.caption)

    text = [element.value for element in dashboard.text]
    for rule in expected["triggered_rules"]:
        assert f"{rule['rule_id']} · {rule['name']}" in text
        assert f":blue-badge[+{rule['weight']} points]" in markdown
        assert rule["explanation"] in text
    if not expected["triggered_rules"]:
        assert any(caption.value == "No rules triggered." for caption in dashboard.caption)

    dashboard.run()
    analyze.assert_called_once_with(url)
    assert dashboard.code[0].value == expected["url"]


def test_progress_matches_the_integer_score_when_a_weight_changes(dashboard, monkeypatch):
    monkeypatch.setitem(config.RULE_WEIGHTS, "R01", 29)
    _submit(dashboard, "http://example.com/")

    assert dashboard.get("progress")[0].value == 29
    assert dashboard.metric[0].value == "29/100"


def test_detailed_analysis_displays_features_and_preserves_query_order(dashboard):
    url = "https://secure.shop.example.co.uk/catalog?q=one+two&q=second&blank="
    _submit(dashboard, url)

    details = dashboard.expander[0]
    assert details.label == "Detailed analysis"
    assert [element.value for element in details.markdown] == [
        "**Protocol**",
        "**Hostname**",
        "**Registered domain**",
        "**Subdomain**",
        "**TLD**",
        "**URL length**",
        "**Path**",
        "**Query parameters**",
    ]
    assert [element.value for element in details.text] == [
        "HTTPS", "secure.shop.example.co.uk", "example.co.uk", "secure.shop", "uk",
        str(len(url)), "/catalog",
    ]
    assert details.code[0].value == '"q" = "one two"\n"q" = "second"\n"blank" = ""'


def test_detailed_analysis_handles_missing_fields_for_ip_addresses(dashboard):
    url = "https://[2001:db8::1]"
    _submit(dashboard, url)

    details = dashboard.expander[0]
    assert [element.value for element in details.text] == [
        "HTTPS", "2001:db8::1", "—", "—", "—", str(len(url)), "—", "No query parameters.",
    ]
    assert not details.code


@pytest.mark.parametrize(
    "url", ["", "   ", "example.com", "ftp://example.com/", "https://example..com", "https://example.com:no"]
)
def test_invalid_submissions_show_the_engine_error_without_a_score(dashboard, url):
    _submit(dashboard, url)

    assert [error.value for error in dashboard.error] == [detector.analyze_url(url)["error"]]
    assert not dashboard.metric
    assert not dashboard.get("progress")
    assert not dashboard.expander


def test_invalid_submission_replaces_an_existing_score(dashboard):
    _submit(dashboard, "https://example.com/")
    assert dashboard.metric

    _submit(dashboard, "https://")

    assert dashboard.error
    assert not dashboard.metric
    assert not dashboard.code


@pytest.mark.parametrize("url", ["https://example.com/", "example.com"])
def test_clear_resets_the_input_and_result_or_error(dashboard, url):
    _submit(dashboard, url)
    dashboard.text_input(key="url_input").input("https://example.net/")

    _click(dashboard, "Clear")

    assert dashboard.text_input(key="url_input").value == ""
    assert not dashboard.metric
    assert not dashboard.error
    assert "analysis" not in dashboard.session_state


def test_submitted_markup_and_url_values_are_rendered_literally(dashboard):
    url = "https://example.com/<b>literal</b>?q=%3Cb%3Eliteral%3C%2Fb%3E&next=https%3A%2F%2Fexample.org"
    _submit(dashboard, url)

    assert dashboard.code[0].value == url
    details = dashboard.expander[0]
    assert "/<b>literal</b>" in [element.value for element in details.text]
    assert details.code[0].value == '"q" = "<b>literal</b>"\n"next" = "https://example.org"'
    assert all(
        "<b>" not in element.value and "https://example.org" not in element.value
        for element in dashboard.markdown
    )
