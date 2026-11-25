"""Score HTTP(S) URLs offline using the final Phase 4D R01–R10 profile."""

import argparse
import json
import re
from dataclasses import dataclass
from collections.abc import Callable, Sequence
from typing import TypedDict
from urllib.parse import unquote

import config
from url_features import RESERVED_SUFFIXES, URLFeatures, URLValidationError, parse_url


_WORD = re.compile(r"[^\W_]+")
_MALFORMED_ESCAPE = re.compile(r"%(?![0-9a-f]{2})", re.IGNORECASE)
_ESCAPED_PATH_STRUCTURE = re.compile(
    r"%(?:25)?(?:2f|5c|0[0-9a-f]|1[0-9a-f]|7f)", re.IGNORECASE
)
CONSONANTS = re.compile("[bcdfghjklmnpqrstvwxz]+")
TRANSITIONS = re.compile(r"(?<=[a-z])(?=[0-9])|(?<=[0-9])(?=[a-z])")


@dataclass(frozen=True)
class SequenceSettings:
    numeric_length: int = config.NUMERIC_LABEL_MIN_LENGTH
    letter_digit_transitions: int = config.LABEL_MIN_LETTER_DIGIT_TRANSITIONS
    consonant_run: int = config.LABEL_MIN_CONSONANT_RUN
    weight: int = config.RULE_WEIGHTS["R10"]

    def __post_init__(self):
        if not all(type(value) is int for value in (
            self.numeric_length, self.letter_digit_transitions, self.consonant_run, self.weight
        )):
            raise TypeError("Sequence lengths, transition counts and weights must be integers")
        if min(self.numeric_length, self.letter_digit_transitions, self.consonant_run) < 1:
            raise ValueError("Pattern lengths and transition counts must be positive")
        if not 0 <= self.weight <= 100:
            raise ValueError("The rule weight must be between 0 and 100")


SETTINGS = SequenceSettings()


@dataclass(frozen=True, slots=True)
class RuleResult:
    rule_id: str
    name: str
    weight: int
    explanation: str | None

    @property
    def detected(self) -> bool:
        return self.explanation is not None


class TriggeredRule(TypedDict):
    rule_id: str
    name: str
    weight: int
    explanation: str


class URLAnalysis(TypedDict):
    url: str | None
    scheme: str | None
    hostname: str | None
    registered_domain: str | None
    subdomain: str | None
    tld: str | None
    path: str | None
    query: str | None
    query_parameters: list[list[str]]
    url_length: int | None
    risk_score: int | None
    risk_level: str | None
    triggered_rules: list[TriggeredRule]
    rules_checked: int
    error: str | None


def _rule_result(rule_id: str, name: str, explanation: str | None) -> RuleResult:
    return RuleResult(rule_id, name, config.RULE_WEIGHTS[rule_id], explanation)


def check_http_usage(features: URLFeatures) -> RuleResult:
    explanation = None
    if features.scheme == "http":
        explanation = "The URL uses HTTP instead of HTTPS."
    return _rule_result("R01", "HTTP Usage", explanation)


def check_ip_hostname(features: URLFeatures) -> RuleResult:
    explanation = None
    if features.ip_version is not None:
        explanation = f"The hostname is a literal IPv{features.ip_version} address."
    return _rule_result("R02", "IP-Based Hostname", explanation)


def check_url_length(features: URLFeatures) -> RuleResult:
    explanation = None
    if features.url_length > config.LONG_URL_THRESHOLD:
        explanation = (
            f"The URL has {features.url_length} characters and exceeds the "
            f"configured limit of {config.LONG_URL_THRESHOLD}."
        )
    return _rule_result("R03", "Unusual URL Length", explanation)


def _matched_keywords(text: str) -> set[str]:
    return config.SUSPICIOUS_KEYWORDS.intersection(_WORD.findall(text.casefold()))


def check_suspicious_keywords(features: URLFeatures) -> RuleResult:
    host_labels = (features.subdomain + "." + features.domain_label).split(".")
    host_text = ".".join(label for label in host_labels if not label.startswith("xn--"))
    host_keywords = _matched_keywords(host_text)
    path_keywords = _matched_keywords(unquote(features.path))

    locations = []
    if host_keywords:
        locations.append(f"the hostname ({', '.join(sorted(host_keywords))})")
    if len(path_keywords) >= config.MIN_PATH_KEYWORDS:
        locations.append(f"the path ({', '.join(sorted(path_keywords))})")
    explanation = None
    if locations:
        explanation = f"Phishing-related keywords appear in {' and '.join(locations)}."
    return _rule_result("R04", "Suspicious Keywords", explanation)


def check_subdomain_depth(features: URLFeatures) -> RuleResult:
    subdomain_count = features.subdomain.count(".") + 1 if features.subdomain else 0
    explanation = None
    if subdomain_count > config.MAX_SUBDOMAIN_LABELS:
        explanation = (
            f"The hostname has {subdomain_count} subdomain labels and exceeds the "
            f"configured limit of {config.MAX_SUBDOMAIN_LABELS}."
        )
        if features.tld is None:
            explanation += " The final hostname label was treated as the suffix."
    return _rule_result("R05", "Excessive Subdomains", explanation)


def check_suspicious_characters(features: URLFeatures) -> RuleResult:
    reasons = []
    if features.has_userinfo:
        reasons.append("The URL authority contains user information before an '@' separator.")
    if "\\" in features.path:
        reasons.append("The path contains a backslash that clients may interpret as a slash.")
    if _ESCAPED_PATH_STRUCTURE.search(features.path):
        reasons.append("The path contains encoded separators or control characters.")
    if _MALFORMED_ESCAPE.search(features.path) or _MALFORMED_ESCAPE.search(features.query):
        reasons.append("The path or query contains a malformed percent escape.")
    return _rule_result("R06", "Suspicious URL Characters", " ".join(reasons) or None)


def check_brand_impersonation(features: URLFeatures) -> RuleResult:
    domain_location = None
    if features.registered_domain:
        domain_location = "The registered domain"
    elif features.tld in RESERVED_SUFFIXES:
        domain_location = f"The label before the reserved .{features.tld} suffix"

    explanation = None
    if domain_location and not features.domain_label.startswith("xn--"):
        domain_tokens = set(features.domain_label.split("-"))
        brands = sorted(
            brand
            for brand, reference_domains in config.BRAND_REFERENCE_DOMAINS.items()
            if brand in domain_tokens and features.registered_domain not in reference_domains
        )
        if brands:
            explanation = (
                f"{domain_location} contains brand tokens ({', '.join(brands)}) "
                "outside their configured reference domains."
            )
    return _rule_result("R07", "Possible Brand Impersonation", explanation)


def check_internationalized_domain(features: URLFeatures) -> RuleResult:
    explanation = None
    if features.is_internationalized:
        explanation = "The hostname uses Unicode or its Punycode representation."
    return _rule_result("R08", "Internationalized Domain", explanation)


def check_domain_structure(features: URLFeatures) -> RuleResult:
    """Check the registrable label once, even when both structural patterns match."""
    label = features.domain_label
    reasons = []
    if features.registered_domain and not label.startswith("xn--"):
        hyphens = label.count("-")
        digits = sum(char.isdigit() for char in label)
        if len(label) >= config.SEGMENTED_LABEL_MIN_LENGTH and hyphens >= config.SEGMENTED_LABEL_MIN_HYPHENS:
            reasons.append(f"The {len(label)}-character domain label contains {hyphens} hyphens.")
        if (digits >= config.DIGIT_HEAVY_MIN_DIGITS
                and digits >= len(label) * config.DIGIT_HEAVY_MIN_FRACTION
                and any(char.isalpha() for char in label)):
            reasons.append(f"The domain label mixes letters with digits in {digits} of its {len(label)} positions.")
    return _rule_result("R09", "Unusual Domain Label Structure", " ".join(reasons) or None)


def check_label_sequences(features: URLFeatures, settings: SequenceSettings) -> RuleResult:
    label = features.domain_label
    reasons = []
    if features.registered_domain and not label.startswith("xn--"):
        if label.isdigit() and len(label) >= settings.numeric_length:
            reasons.append(f"The registrable label consists entirely of {len(label)} digits.")
        transitions = len(TRANSITIONS.findall(label))
        if transitions >= settings.letter_digit_transitions:
            reasons.append(f"The registrable label changes between adjacent letters and digits {transitions} times.")
        longest = max(map(len, CONSONANTS.findall(label)), default=0)
        if longest >= settings.consonant_run:
            reasons.append(f"The registrable label contains {longest} consecutive ASCII consonants (excluding y).")
    # Both rules describe the same registrable label. Keep the historical R09 contribution first.
    if reasons and check_domain_structure(features).detected:
        reasons.clear()
    return RuleResult("R10", "Unusual Domain Label Sequences", settings.weight, " ".join(reasons) or None)


_BASELINE_RULES = (
    check_http_usage,
    check_ip_hostname,
    check_url_length,
    check_suspicious_keywords,
    check_subdomain_depth,
    check_suspicious_characters,
    check_brand_impersonation,
    check_internationalized_domain,
)
_PHASE4B_RULES = (*_BASELINE_RULES, check_domain_structure)


def classify_score(score: int) -> str:
    """Classify a score on the configured heuristic scale."""
    if score >= config.HIGH_RISK_SCORE_THRESHOLD:
        return "High Risk"
    if score >= config.SUSPICIOUS_SCORE_THRESHOLD:
        return "Suspicious"
    return "Low Risk"


def analyze_url(url: object, *, settings: SequenceSettings = SETTINGS) -> URLAnalysis:
    """Return serializable URL features and a score, or a structured validation error."""
    return _analyze(url, (*_PHASE4B_RULES, lambda f: check_label_sequences(f, settings)))


def analyze_url_phase4b(url: object) -> URLAnalysis:
    """Run the historical nine-rule Phase 4B profile for paired comparisons."""
    return _analyze(url, _PHASE4B_RULES)


def analyze_url_baseline(url: object) -> URLAnalysis:
    """Run the original eight-rule Phase 4 profile for paired comparisons."""
    return _analyze(url, _BASELINE_RULES)


def _analyze(url: object, rules: Sequence[Callable[[URLFeatures], RuleResult]]) -> URLAnalysis:
    analysis = URLAnalysis(
        url=url if isinstance(url, str) else None,
        scheme=None,
        hostname=None,
        registered_domain=None,
        subdomain=None,
        tld=None,
        path=None,
        query=None,
        query_parameters=[],
        url_length=None,
        risk_score=None,
        risk_level=None,
        triggered_rules=[],
        rules_checked=0,
        error=None,
    )
    try:
        features = parse_url(url)
    except URLValidationError as exc:
        analysis["error"] = str(exc)
        return analysis

    triggered_rules = []
    for check in rules:
        result = check(features)
        if result.explanation is not None:
            triggered_rules.append(
                TriggeredRule(
                    rule_id=result.rule_id,
                    name=result.name,
                    weight=result.weight,
                    explanation=result.explanation,
                )
            )

    score = min(sum(rule["weight"] for rule in triggered_rules), config.MAX_RISK_SCORE)
    analysis.update(
        url=features.url,
        scheme=features.scheme,
        hostname=features.hostname,
        registered_domain=features.registered_domain,
        subdomain=features.subdomain,
        tld=features.tld,
        path=features.path,
        query=features.query,
        query_parameters=[list(pair) for pair in features.query_parameters],
        url_length=features.url_length,
        risk_score=score,
        risk_level=classify_score(score),
        triggered_rules=triggered_rules,
        rules_checked=len(rules),
    )
    return analysis


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url", help="An HTTP or HTTPS URL to analyze")
    args = parser.parse_args()
    analysis = analyze_url(args.url)
    print(json.dumps(analysis, indent=2))
    return 2 if analysis["error"] is not None else 0


if __name__ == "__main__":
    raise SystemExit(main())
