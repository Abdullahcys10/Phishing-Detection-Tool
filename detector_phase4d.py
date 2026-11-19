"""Phase 4D offline detector. The Phase 4 and Phase 4B profiles live in detector.py."""

import argparse
from dataclasses import dataclass
import json
import re

from detector import RuleResult, URLAnalysis, _analyze, _RULES, check_domain_structure
from url_features import URLFeatures


@dataclass(frozen=True)
class SequenceSettings:
    numeric_length: int = 6
    letter_digit_transitions: int = 3
    consonant_run: int = 7
    weight: int = 30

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
CONSONANTS = re.compile("[bcdfghjklmnpqrstvwxz]+")
TRANSITIONS = re.compile(r"(?<=[a-z])(?=[0-9])|(?<=[0-9])(?=[a-z])")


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


def analyze_url(url: object, *, settings: SequenceSettings = SETTINGS) -> URLAnalysis:
    """Score one URL using the shared offline parser, output schema and historical risk bands."""
    return _analyze(url, (*_RULES, lambda f: check_label_sequences(f, settings)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url")
    result = analyze_url(parser.parse_args().url)
    print(json.dumps(result, indent=2))
    raise SystemExit(2 if result["error"] else 0)
