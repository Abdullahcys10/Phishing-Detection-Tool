import json
from pathlib import Path
import socket
import subprocess
import sys

import pandas as pd
import pytest

from detector import SequenceSettings, analyze_url, analyze_url_baseline, analyze_url_phase4b
from phase4d_explore import measurements
from phase4d_validate import discovery_comparison, metric_table, paired_gain, score
from url_features import parse_url


@pytest.mark.parametrize(("label", "matches"), [
    ("12345", False), ("123456", True), ("ab1cd", False), ("a1b2", True),
    ("a1-b2", False), ("bcdfgh", False), ("bcdfghj", True),
    ("bcd-fghj", False), ("bcdyfgh", False), ("bcdfghj1a2", True),
])
def test_sequence_boundaries_and_explanations(label, matches):
    url = f"https://{label}.org/"
    result = analyze_url(url)
    before = analyze_url_phase4b(url)
    rules = [r for r in result["triggered_rules"] if r["rule_id"] == "R10"]
    assert len(rules) == int(matches)
    assert result["risk_score"] == before["risk_score"] + 30 * int(matches)
    if matches:
        assert rules[0]["explanation"] and rules[0]["weight"] == 30
    if label == "bcdfghj1a2":
        assert "7 consecutive" in rules[0]["explanation"] and "3 times" in rules[0]["explanation"]


@pytest.mark.parametrize("url", [
    "https://123456.example.org/path/bcdfghj?q=a1b2", "https://123456.example/",
    "https://a1b2.internal/", "https://xn--bcher-kva.org/", "https://192.0.2.1/",
    "https://[2001:db8::1]/", "https://example.org/a1b2/123456",
])
def test_outside_registrable_ascii_label_preserves_old_score(url):
    old, new = analyze_url_phase4b(url), analyze_url(url)
    assert new == {**old, "rules_checked": 10}


def test_private_suffix_and_overlap_precedence():
    assert analyze_url("https://a1b2.github.io")["triggered_rules"][0]["rule_id"] == "R10"
    url = "https://a1b2c3d4.org/"
    old, new = analyze_url_phase4b(url), analyze_url(url)
    assert [r["rule_id"] for r in new["triggered_rules"]] == ["R09"]
    assert old["risk_score"] == new["risk_score"] == 30
    assert analyze_url_baseline(url)["risk_score"] == 0


def test_configuration_isolated_and_existing_error_schema(monkeypatch):
    def reject_network(*args, **kwargs):
        pytest.fail("Scoring attempted network access")

    monkeypatch.setattr(socket, "getaddrinfo", reject_network)
    monkeypatch.setattr(socket.socket, "connect", reject_network)
    url = "https://a1b2.org/"
    assert analyze_url(url, settings=SequenceSettings(weight=17))["risk_score"] == 17
    assert analyze_url(url, settings=SequenceSettings(letter_digit_transitions=4))["risk_score"] == 0
    assert analyze_url(url)["risk_score"] == 30 and analyze_url_phase4b(url)["risk_score"] == 0
    invalid = analyze_url("https://bad..host/")
    assert invalid == analyze_url_phase4b("https://bad..host/")
    assert json.loads(json.dumps(invalid)) == invalid
    with pytest.raises(ValueError):
        SequenceSettings(weight=-1)
    with pytest.raises(TypeError):
        SequenceSettings(weight=12.5)


def test_legacy_bands_corroboration_and_cli():
    url = "http://name@bcdfghj.org/"
    result = analyze_url(url)
    assert (result["risk_score"], result["risk_level"]) == (60, "High Risk")
    cli = Path(__file__).resolve().parents[1] / "detector.py"
    proc = subprocess.run([sys.executable, str(cli), url], capture_output=True, text=True, check=True)
    assert json.loads(proc.stdout) == result


@pytest.mark.parametrize(("url", "score", "level"), [
    ("https://www.microsoft.com", 0, "Low Risk"),
    ("http://www.microsoft-update.bid", 35, "Suspicious"),
    ("http://www.microsoft-update-cdn.com", 65, "High Risk"),
])
def test_demo_urls_keep_their_published_scores(url, score, level):
    result = analyze_url(url)
    assert (result["risk_score"], result["risk_level"], result["rules_checked"]) == (score, level, 10)


def test_discovery_formulas_match_three_production_profiles():
    urls = ["https://a1b2.org/", "https://bcd-fghj.org/", "https://bcdfghj.org/",
            "https://123456.org/", "https://a1b2c3d4.org/", "https://normal.org/"]
    rows = pd.DataFrame({"source_record": range(6), "group_id": range(6),
                         "URL": urls, "label": [0, 0, 1, 0, 1, 1]})
    predictions = score(rows)
    discovery = []
    for r in rows.itertuples():
        result = analyze_url_phase4b(r.URL)
        ids = [rule["rule_id"] for rule in result["triggered_rules"]]
        discovery.append(dict(label=r.label, score=result["risk_score"], rules=",".join(ids) or "none",
                              r09="R09" in ids, **measurements(parse_url(r.URL))))
    assert discovery_comparison(pd.DataFrame(discovery)) == metric_table(predictions)
    gain = paired_gain(predictions, 0)
    assert gain["added"] == 2 and gain["lost"] == 0
