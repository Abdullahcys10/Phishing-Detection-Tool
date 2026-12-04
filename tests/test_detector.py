import json
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

import config
from detector import analyze_url, check_brand_impersonation, check_http_usage
from url_features import parse_url


def rule_ids(result):
    return [rule["rule_id"] for rule in result["triggered_rules"]]


def test_ordinary_https_has_zero_risk_and_serializable_features():
    url = "https://www.example.com/help?lang=en&lang=fr&blank="
    result = analyze_url(url)

    assert result == {
        "url": url,
        "scheme": "https",
        "hostname": "www.example.com",
        "registered_domain": "example.com",
        "subdomain": "www",
        "tld": "com",
        "path": "/help",
        "query": "lang=en&lang=fr&blank=",
        "query_parameters": [["lang", "en"], ["lang", "fr"], ["blank", ""]],
        "url_length": len(url),
        "risk_score": 0,
        "risk_level": "Low Risk",
        "triggered_rules": [],
        "rules_checked": 10,
        "error": None,
    }
    assert json.loads(json.dumps(result)) == result


def test_http_is_a_weak_indicator_with_a_rule_result():
    result = analyze_url("http://example.com/")
    rule = check_http_usage(parse_url("http://example.com/"))
    clean_rule = check_http_usage(parse_url("https://example.com/"))

    assert rule.detected is True
    assert clean_rule.detected is False
    assert clean_rule.explanation is None
    assert result["triggered_rules"] == [
        {
            "rule_id": "R01",
            "name": "HTTP Usage",
            "weight": 5,
            "explanation": "The URL uses HTTP instead of HTTPS.",
        }
    ]
    assert result["risk_score"] == 5
    assert result["risk_level"] == "Low Risk"


@pytest.mark.parametrize(
    ("host", "version"), [("192.0.2.1", "IPv4"), ("[2001:db8::1]", "IPv6")]
)
def test_ip_address_triggers_the_ip_rule(host, version):
    result = analyze_url(f"https://{host}/")

    assert result["registered_domain"] is None
    assert rule_ids(result) == ["R02"]
    assert version in result["triggered_rules"][0]["explanation"]


def test_length_threshold_is_configurable_and_exclusive(monkeypatch):
    base = "https://example.com/"
    monkeypatch.setattr(config, "LONG_URL_THRESHOLD", len(base) + 1)

    assert rule_ids(analyze_url(base + "a")) == []
    assert rule_ids(analyze_url(base + "ab")) == ["R03"]


@pytest.mark.parametrize(
    ("url", "location"),
    [
        ("https://verify.example.com/", "hostname (verify)"),
        ("https://example.com/%6Cogin/update", "path (login, update)"),
        ("https://account.example.com/verify/password", "hostname (account) and the path"),
    ],
)
def test_keywords_require_context_and_explain_where_they_matched(url, location):
    result = analyze_url(url)

    assert rule_ids(result) == ["R04"]
    assert location in result["triggered_rules"][0]["explanation"]
    assert result["risk_level"] == "Low Risk"


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com/login?next=%2Faccount&action=verify",
        "https://accounting.example.org/updates/loginish",
        "https://example.net/login/login",
        "https://example.com/user@example.org?email=user%40example.org",
        "https://example.com/My%20File?q=one%2Ftwo&discount=50%25&empty=",
    ],
)
def test_common_paths_keywords_and_query_encoding_do_not_trigger_rules(url):
    result = analyze_url(url)

    assert result["error"] is None
    assert rule_ids(result) == []


def test_subdomain_depth_uses_the_public_suffix_boundary():
    assert rule_ids(analyze_url("https://a.b.c.example.co.uk/")) == []
    result = analyze_url("https://a.b.c.d.example.co.uk/")

    assert rule_ids(result) == ["R05"]
    assert "4 subdomain labels" in result["triggered_rules"][0]["explanation"]


@pytest.mark.parametrize("suffix", ["test", "internal"])
def test_subdomain_depth_excludes_the_domain_and_suffix_when_registration_is_unknown(suffix):
    assert rule_ids(analyze_url(f"https://a.b.c.example.{suffix}/")) == []
    result = analyze_url(f"https://a.b.c.d.example.{suffix}/")

    assert result["registered_domain"] is None
    assert rule_ids(result) == ["R05"]
    assert "4 subdomain labels" in result["triggered_rules"][0]["explanation"]


@pytest.mark.parametrize(
    ("url", "message"),
    [
        ("https://example.org@example.com/", "user information"),
        ("https://example.com/a%2Fb", "encoded separators"),
        ("https://example.com/a%255cb", "encoded separators"),
        ("https://example.com/a%0Db", "control characters"),
        (r"https://example.com/a\b", "backslash"),
        ("https://example.com/file%", "malformed percent escape"),
        ("https://example.com/?q=%xy", "malformed percent escape"),
    ],
)
def test_suspicious_character_rule_explains_the_structure(url, message):
    result = analyze_url(url)

    assert rule_ids(result) == ["R06"]
    assert message in result["triggered_rules"][0]["explanation"]


def test_suspicious_characters_count_once_even_with_multiple_reasons():
    result = analyze_url("https://example.org@example.com/a%2Fb?q=%")
    [rule] = result["triggered_rules"]

    assert rule["weight"] == result["risk_score"] == config.RULE_WEIGHTS["R06"]
    assert "user information" in rule["explanation"]
    assert "encoded separators" in rule["explanation"]
    assert "malformed percent escape" in rule["explanation"]


@pytest.mark.parametrize("label", ["bücher", "xn--bcher-kva"])
def test_internationalization_is_a_weak_indicator(label):
    result = analyze_url(f"https://{label}.example.com/")

    assert rule_ids(result) == ["R08"]
    assert result["risk_level"] == "Low Risk"


def test_brand_matches_are_limited_to_unlisted_registered_domains(monkeypatch):
    monkeypatch.setattr(config, "BRAND_REFERENCE_DOMAINS", {"example": {"example.org"}})

    result = analyze_url("https://shop.example.net/")
    assert rule_ids(result) == ["R07"]
    assert "brand tokens (example)" in result["triggered_rules"][0]["explanation"]
    assert rule_ids(analyze_url("https://shop.Example.ORG./")) == []


def test_default_brand_references_match_normalized_domain_boundaries():
    assert rule_ids(analyze_url("https://shop.PayPal.COM.:443/login")) == []
    assert rule_ids(analyze_url("https://paypal.com.example.org/")) == []
    result = analyze_url("https://paypal-verify.com/login")

    assert result["registered_domain"] == "paypal-verify.com"
    assert rule_ids(result) == ["R04", "R07"]


def test_brand_keyword_combination_on_the_reported_reserved_url():
    result = analyze_url("http://paypal-login-verify.example/account/password")

    assert result["registered_domain"] is None
    assert rule_ids(result) == ["R01", "R04", "R07"]
    assert "before the reserved .example suffix" in result["triggered_rules"][-1]["explanation"]
    assert result["risk_score"] == 35
    assert result["risk_level"] == "Suspicious"


def test_reserved_domain_brand_match_can_remain_low_risk():
    result = analyze_url("https://paypal.test/")

    assert rule_ids(result) == ["R07"]
    assert result["risk_score"] == 20
    assert result["risk_level"] == "Low Risk"
    assert rule_ids(analyze_url("https://pineapple.example/")) == []
    assert rule_ids(analyze_url("https://paypal.example.test/")) == []


def test_unlisted_suffix_does_not_enable_brand_matching():
    result = analyze_url("https://paypal-verify.internal/")

    assert result["registered_domain"] is None
    assert rule_ids(result) == ["R04"]


def test_brand_tokens_match_dash_boundaries_in_the_domain_label_only(monkeypatch):
    monkeypatch.setattr(config, "BRAND_REFERENCE_DOMAINS", {"brand": {"example.org"}})
    features = parse_url("https://brand.example.net/brand?brand=brand")

    assert not check_brand_impersonation(features).detected
    assert not check_brand_impersonation(
        replace(features, domain_label="testbrand", registered_domain="testbrand.net")
    ).detected
    assert check_brand_impersonation(
        replace(features, domain_label="brand-test", registered_domain="brand-test.net")
    ).detected


def test_combined_rules_accumulate_in_order(monkeypatch):
    monkeypatch.setattr(config, "BRAND_REFERENCE_DOMAINS", {"example": {"example.org"}})
    url = "http://example.org@a.b.c.verify.xn--bcher-kva.example.net/a%2Fb/" + "x" * 120
    result = analyze_url(url)

    assert rule_ids(result) == ["R01", "R03", "R04", "R05", "R06", "R07", "R08"]
    assert result["hostname"] == "a.b.c.verify.xn--bcher-kva.example.net"
    assert result["registered_domain"] == "example.net"
    assert result["risk_score"] == sum(rule["weight"] for rule in result["triggered_rules"]) == 90
    assert result["risk_level"] == "High Risk"
    assert result["rules_checked"] == 10


def test_independent_indicators_accumulate_when_registered_domain_is_unknown():
    url = "http://example.org@a.b.c.d.xn--bcher-kva.portal.internal/verify/password%2F" + "x" * 120
    result = analyze_url(url)

    assert result["registered_domain"] is None
    assert rule_ids(result) == ["R01", "R03", "R04", "R05", "R06", "R08"]
    assert result["risk_score"] == 70
    assert result["risk_level"] == "High Risk"
    assert result["rules_checked"] == 10


@pytest.mark.parametrize(
    ("score", "level"),
    [
        (0, "Low Risk"),
        (29, "Low Risk"),
        (30, "Suspicious"),
        (59, "Suspicious"),
        (60, "High Risk"),
        (100, "High Risk"),
    ],
)
def test_risk_classification_boundaries(monkeypatch, score, level):
    monkeypatch.setitem(config.RULE_WEIGHTS, "R01", score)
    result = analyze_url("http://example.com/")

    assert result["risk_score"] == score
    assert result["risk_level"] == level


@pytest.mark.parametrize(("url", "rules", "score", "level"), [
    ("https://192.0.2.1/", ["R02"], 25, "Low Risk"),
    ("http://192.0.2.1/", ["R01", "R02"], 30, "Suspicious"),
    ("https://name@a1b2.org/", ["R06", "R10"], 55, "Suspicious"),
    ("http://name@a1b2.org/", ["R01", "R06", "R10"], 60, "High Risk"),
])
def test_real_urls_on_each_side_of_the_risk_boundaries(url, rules, score, level):
    result = analyze_url(url)

    assert rule_ids(result) == rules
    assert (result["risk_score"], result["risk_level"]) == (score, level)


# These record known limits of the frozen rules, not desired behavior.
@pytest.mark.parametrize(("url", "rules"), [
    ("https://pаypal.com/", ["R08"]),  # Cyrillic "a"
    ("https://paypallogin.com/", []),
    ("https://example.com/a%25252fb", []),
    ("https://example.com/ver%2569fy/log%2569n", []),
])
def test_known_evasions_keep_their_documented_result(url, rules):
    assert rule_ids(analyze_url(url)) == rules


def test_combined_score_is_capped_at_100(monkeypatch):
    monkeypatch.setitem(config.RULE_WEIGHTS, "R06", 100)
    result = analyze_url("http://example.org@example.com/")

    assert sum(rule["weight"] for rule in result["triggered_rules"]) == 105
    assert result["risk_score"] == 100


@pytest.mark.parametrize(
    "url", [None, 123, "", "example.com", "mailto:u@example.com", "https://", "https://example.com:x"]
)
def test_invalid_inputs_return_unscored_results(url):
    result = analyze_url(url)

    assert result.keys() == analyze_url("https://example.com").keys()
    assert result["url"] == (url if isinstance(url, str) else None)
    assert result["error"]
    assert result["hostname"] is None
    assert result["risk_score"] is None
    assert result["risk_level"] is None
    assert result["triggered_rules"] == []
    assert result["rules_checked"] == 0
    assert json.loads(json.dumps(result)) == result


@pytest.mark.parametrize(
    ("url", "status"), [("https://example.com/?q=one&x=two", 0), ("example.com", 2)]
)
def test_command_line_emits_json_with_expected_exit_status(url, status):
    detector = Path(__file__).resolve().parents[1] / "detector.py"
    process = subprocess.run([sys.executable, str(detector), url], capture_output=True, text=True)

    assert process.returncode == status
    assert process.stderr == ""
    assert json.loads(process.stdout) == analyze_url(url)
