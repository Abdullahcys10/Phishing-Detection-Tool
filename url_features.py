"""Validate and extract URL features without making network requests."""

from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address
from unicodedata import category
from urllib.parse import parse_qsl, urlsplit

import idna
import tldextract


# RFC 2606 reserves these top-level names for documentation and special use.
RESERVED_SUFFIXES = frozenset({"example", "test", "invalid", "localhost"})

_EXTRACT_DOMAIN = tldextract.TLDExtract(
    suffix_list_urls=(),
    cache_dir=None,
    fallback_to_snapshot=True,
    include_psl_private_domains=True,
)


class URLValidationError(ValueError):
    """The input could not be interpreted as a supported HTTP(S) URL."""


@dataclass(frozen=True, slots=True)
class URLFeatures:
    url: str
    scheme: str
    hostname: str
    registered_domain: str | None
    domain_label: str
    subdomain: str
    tld: str | None
    path: str
    query: str
    query_parameters: tuple[tuple[str, str], ...]
    url_length: int
    ip_version: int | None
    has_userinfo: bool
    is_internationalized: bool


def _normalize_host(host_and_port: str) -> tuple[str, int | None, bool]:
    if host_and_port.startswith("["):
        raw_host, closing_bracket, port_suffix = host_and_port[1:].partition("]")
        if not closing_bracket or (port_suffix and not port_suffix.startswith(":")):
            raise URLValidationError("Use square brackets around an IPv6 address.")
        if "%" in raw_host:
            raise URLValidationError("IPv6 addresses with zone identifiers are unsupported.")
        try:
            return str(IPv6Address(raw_host)), 6, False
        except ValueError as exc:
            raise URLValidationError("Use a valid IPv6 address inside square brackets.") from exc

    raw_host = host_and_port.partition(":")[0]
    if not raw_host:
        raise URLValidationError("The URL must include a hostname.")
    try:
        hostname = idna.encode(raw_host, uts46=True).decode("ascii").removesuffix(".")
    except idna.IDNAError as exc:
        raise URLValidationError("The URL contains an invalid hostname.") from exc

    try:
        return str(IPv4Address(hostname)), 4, False
    except ValueError:
        pass

    labels = hostname.split(".")
    last_label = labels[-1]
    # Browsers can interpret some nonstandard numeric hosts as IP addresses.
    if last_label.isdecimal() or (
        last_label.startswith("0x")
        and all(char in "0123456789abcdef" for char in last_label[2:])
    ):
        raise URLValidationError("Use standard dotted-decimal notation for IPv4 addresses.")

    internationalized = not raw_host.isascii() or any(
        label.startswith("xn--") for label in labels
    )
    return hostname, None, internationalized


def parse_url(url: object) -> URLFeatures:
    """Return normalized features or raise URLValidationError with a user-facing message."""
    if not isinstance(url, str) or not url.strip(" "):
        raise URLValidationError("Enter a non-empty URL string.")

    cleaned_url = url.strip(" ")
    # Check before urlsplit can silently remove whitespace or control characters.
    if any(char.isspace() or category(char) in {"Cc", "Cs"} for char in cleaned_url):
        raise URLValidationError("Encode whitespace in URLs and remove control characters.")

    try:
        parts = urlsplit(cleaned_url)
    except ValueError as exc:
        raise URLValidationError("The URL contains a malformed hostname or authority.") from exc

    if parts.scheme not in {"http", "https"}:
        raise URLValidationError("Enter an explicit http:// or https:// URL.")
    if not parts.netloc:
        raise URLValidationError("The URL must include a hostname after the scheme.")
    if "\\" in parts.netloc:
        raise URLValidationError("The URL authority contains an ambiguous backslash.")

    _, userinfo_separator, host_and_port = parts.netloc.rpartition("@")
    try:
        port = parts.port
    except ValueError as exc:
        raise URLValidationError("The URL port must be an integer from 0 to 65535.") from exc
    if port is None and host_and_port.endswith(":"):
        raise URLValidationError("Include a port number after the colon or omit the colon.")

    hostname, ip_version, internationalized = _normalize_host(host_and_port)
    registered_domain = None
    domain_label = ""
    subdomain = ""
    tld = None
    if ip_version is None:
        domain = _EXTRACT_DOMAIN.extract_str(hostname)
        registered_domain = domain.top_domain_under_public_suffix or None
        domain_label = domain.domain
        subdomain = domain.subdomain
        if domain.suffix:
            tld = hostname.rsplit(".", 1)[-1]
        elif subdomain:
            # Without a suffix match, tldextract puts the final label in domain.
            # Use that label as a suffix for lexical checks only.
            subdomain, _, domain_label = subdomain.rpartition(".")
            if domain.domain in RESERVED_SUFFIXES:
                tld = domain.domain

    return URLFeatures(
        url=cleaned_url,
        scheme=parts.scheme,
        hostname=hostname,
        registered_domain=registered_domain,
        domain_label=domain_label,
        subdomain=subdomain,
        tld=tld,
        path=parts.path,
        query=parts.query,
        query_parameters=tuple(parse_qsl(parts.query, keep_blank_values=True)),
        url_length=len(cleaned_url),
        ip_version=ip_version,
        has_userinfo=bool(userinfo_separator),
        is_internationalized=internationalized,
    )
