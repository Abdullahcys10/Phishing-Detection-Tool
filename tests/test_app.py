from pathlib import Path
import socket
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
    app.text_input[0].input(url)
    _click(app, "Analyze URL")


def test_dashboard_starts_with_a_url_form_and_no_analysis(dashboard):
    assert dashboard.title[0].value == "Phishing URL Detection Tool"
    assert any("Phase 4D" in caption.value for caption in dashboard.caption)
    assert dashboard.text_input[0].value == ""
    assert [button.label for button in dashboard.button] == ["Analyze URL", "Clear"]
    assert not dashboard.metric
    assert not dashboard.error


def test_dashboard_submission_works_with_external_network_blocked(monkeypatch):
    attempts = []

    def require_local(host):
        if host not in {"localhost", "127.0.0.1", "::1"}:
            attempts.append(host)
            raise AssertionError("Unexpected outbound network operation")

    resolve = socket.getaddrinfo

    def local_resolve(host, *args, **kwargs):
        require_local(host)
        return resolve(host, *args, **kwargs)

    def local_connection(method):
        def connect(sock, address):
            # Windows asyncio implements its wake-up socket pair over loopback.
            if sock.family in (socket.AF_INET, socket.AF_INET6):
                require_local(address[0])
            return method(sock, address)
        return connect

    monkeypatch.setattr(socket, "getaddrinfo", local_resolve)
    for method in ("connect", "connect_ex"):
        monkeypatch.setattr(socket.socket, method, local_connection(getattr(socket.socket, method)))
    app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py")).run()
    _submit(app, "http://name@a1b2.org/")
    assert app.metric[0].value == "60/100"
    assert app.session_state["analysis"]["risk_level"] == "High Risk"
    _submit(app, "https://")
    assert app.error and not app.metric
    assert attempts == []


@pytest.mark.parametrize(
    ("url", "color"),
    [
        ("https://example.com/", "green"),
        ("https://a1b2.example.com/", "green"),
        ("https://a1b2.org/", "orange"),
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
    low_risk = expected["risk_level"] == "Low Risk"
    assert any("does not mean the website is safe" in info.value for info in dashboard.info) == low_risk
    assert any("does not prove" in caption.value for caption in dashboard.caption) != low_risk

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
    previous_key = dashboard.text_input[0].key
    dashboard.text_input[0].input("https://example.net/")

    _click(dashboard, "Clear")

    assert dashboard.text_input[0].value == ""
    assert dashboard.text_input[0].key != previous_key
    assert not dashboard.metric
    assert not dashboard.error
    assert "analysis" not in dashboard.session_state


def test_repeated_submissions_after_clear_use_only_the_new_input(dashboard):
    for url in ("http://name@a1b2.org/", "https://", "https://example.org/help"):
        expected = detector.analyze_url(url)
        _submit(dashboard, url)
        assert dashboard.session_state["analysis"] == expected
        if expected["error"]:
            assert [error.value for error in dashboard.error] == [expected["error"]]
            assert not dashboard.metric
        else:
            assert dashboard.code[0].value == url
            assert dashboard.metric[0].value == f"{expected['risk_score']}/100"
            assert not dashboard.error

        _click(dashboard, "Clear")
        assert dashboard.text_input[0].value == ""
        assert "analysis" not in dashboard.session_state
        assert not dashboard.metric and not dashboard.error and not dashboard.code
        assert any(heading.value == "Risk scale" for heading in dashboard.subheader)


def test_invisible_characters_are_shown_as_codes_without_changing_the_analysis(dashboard):
    url = "https://example.com/‮gpj.exe​"
    _submit(dashboard, url)

    assert dashboard.code[0].value == "https://example.com/[U+202E]gpj.exe[U+200B]"
    assert "/[U+202E]gpj.exe[U+200B]" in [element.value for element in dashboard.expander[0].text]
    assert "invisible characters" in dashboard.warning[0].value
    assert dashboard.session_state["analysis"] == detector.analyze_url(url)
    assert dashboard.session_state["analysis"]["url"] == url

    _submit(dashboard, "https://example.com/café/مرحبا")
    assert dashboard.code[0].value == "https://example.com/café/مرحبا"
    assert not dashboard.warning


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
