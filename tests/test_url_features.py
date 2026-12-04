import os
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from url_features import URLValidationError, parse_url


def test_extracts_normalized_url_features():
    url = "HTTPS://WWW.Shop.Example.CO.UK.:443/catalog?q=one+two&q=%E2%9C%93&blank=#top"
    features = parse_url(f"  {url}  ")

    assert features.url == url
    assert features.scheme == "https"
    assert features.hostname == "www.shop.example.co.uk"
    assert features.registered_domain == "example.co.uk"
    assert features.subdomain == "www.shop"
    assert features.tld == "uk"
    assert features.path == "/catalog"
    assert features.query == "q=one+two&q=%E2%9C%93&blank="
    assert features.query_parameters == (("q", "one two"), ("q", "✓"), ("blank", ""))
    assert features.url_length == len(url)


def test_uses_private_public_suffix_entries_for_tenant_boundaries():
    features = parse_url("https://www.example.github.io/")

    assert features.registered_domain == "example.github.io"
    assert features.subdomain == "www"
    assert features.tld == "io"


@pytest.mark.parametrize("hostname", ["localhost", "intranet"])
def test_accepts_single_label_hosts(hostname):
    features = parse_url(f"http://{hostname}:8080/")

    assert features.registered_domain is None
    assert features.tld is None
    assert features.domain_label == hostname
    assert features.subdomain == ""


@pytest.mark.parametrize("suffix", ["example", "test", "invalid", "localhost"])
def test_extracts_reserved_suffix_boundaries_without_a_registered_domain(suffix):
    features = parse_url(f"https://a.b.Example.{suffix.upper()}./")

    assert features.registered_domain is None
    assert features.tld == suffix
    assert features.domain_label == "example"
    assert features.subdomain == "a.b"


def test_unlisted_suffix_uses_a_label_boundary_without_claiming_registration():
    features = parse_url("https://a.b.example.internal/")

    assert features.registered_domain is None
    assert features.tld is None
    assert features.domain_label == "example"
    assert features.subdomain == "a.b"


@pytest.mark.parametrize(
    ("url", "hostname", "version"),
    [
        ("https://192.0.2.1:8443/a", "192.0.2.1", 4),
        ("https://[2001:0DB8::1]:443/a", "2001:db8::1", 6),
    ],
)
def test_extracts_ip_hosts(url, hostname, version):
    features = parse_url(url)

    assert features.hostname == hostname
    assert features.ip_version == version
    assert features.registered_domain is None
    assert features.subdomain == ""
    assert features.tld is None


@pytest.mark.parametrize("label", ["bücher", "xn--bcher-kva"])
def test_normalizes_internationalized_hosts(label):
    features = parse_url(f"https://{label}.example.com/")

    assert features.hostname == "xn--bcher-kva.example.com"
    assert features.registered_domain == "example.com"
    assert features.is_internationalized


@pytest.mark.parametrize(("host", "normalized"), [
    ("example.com。evil.org", "example.com.evil.org"),
    ("exam​ple.com", "example.com"),
    ("１９２.0.2.1", "192.0.2.1"),
])
def test_normalizes_deceptive_unicode_hosts_to_the_real_destination(host, normalized):
    assert parse_url(f"https://{host}/").hostname == normalized


def test_uses_the_actual_host_when_authority_contains_user_information():
    features = parse_url("https://example.org:secret@example.com:443/path")

    assert features.hostname == "example.com"
    assert features.has_userinfo


@pytest.mark.parametrize(
    ("url", "message"),
    [
        (None, "non-empty URL string"),
        ("   ", "non-empty URL string"),
        ("example.com/path", "explicit"),
        ("//example.com/path", "explicit"),
        ("ftp://example.com/path", "explicit"),
        ("https:///path", "hostname"),
        ("https://:443/path", "hostname"),
        ("https://example.org@/path", "hostname"),
        ("https://example.com:/", "port number"),
        ("https://example.com:-1/", "port must"),
        ("https://example.com:65536/", "port must"),
        ("https://example.com:https/", "port must"),
        ("https://[2001:db8::1/", "malformed"),
        ("https://[2001:db8::1]extra/", "hostname|brackets"),
        ("https://[v1.address]/", "IPv6"),
        ("https://[fe80::1%25local]/", "zone identifiers"),
        ("https://192.0.2.999/", "IPv4"),
        ("https://192.0.2.01/", "IPv4"),
        ("https://3221225985/", "IPv4"),
        ("https://127.1/", "IPv4"),
        ("https://0x7f.0.0.1/", "IPv4"),
        ("https://example.com:\u0668\u0660/", "port must"),
        ("https://foo_bar.example.com/", "invalid hostname"),
        ("https://" + "a" * 64 + ".com/", "invalid hostname"),
        ("https://ex ample.com/", "whitespace"),
        ("https://ex\nample.com/", "control characters"),
        ("\thttps://example.com/", "whitespace"),
        ("https://example.com/\ud800", "control characters"),
        ("https://example..com/", "invalid hostname"),
        ("https://%65xample.com/", "invalid hostname"),
        ("https://xn--.example.com/", "invalid hostname"),
        (r"https://example.org\@example.com/", "ambiguous backslash"),
    ],
)
def test_rejects_invalid_urls_with_a_clear_error(url, message):
    with pytest.raises(URLValidationError, match=message):
        parse_url(url)


def test_first_extraction_works_without_network_or_suffix_cache():
    script = """
from unittest.mock import patch

with (
    patch('socket.getaddrinfo', side_effect=AssertionError('DNS is forbidden')),
    patch('socket.socket.connect', side_effect=AssertionError('Network is forbidden')),
    patch('requests.sessions.Session.send', side_effect=AssertionError('HTTP is forbidden')),
):
    from url_features import parse_url

    assert parse_url('https://www.example.co.uk/').registered_domain == 'example.co.uk'
"""
    with TemporaryDirectory() as temp_dir:
        cache_dir = Path(temp_dir) / "suffix-cache"
        subprocess.run(
            [sys.executable, "-c", script],
            cwd=Path(__file__).resolve().parents[1],
            env={**os.environ, "TLDEXTRACT_CACHE": str(cache_dir)},
            check=True,
        )

        assert not cache_dir.exists()
