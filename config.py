"""Default thresholds, rule weights, and brand references for the detector."""

LONG_URL_THRESHOLD = 120
MAX_SUBDOMAIN_LABELS = 3
MIN_PATH_KEYWORDS = 2
SUSPICIOUS_KEYWORDS = frozenset({"verify", "account", "password", "login", "update"})

RULE_WEIGHTS = {
    "R01": 5,
    "R02": 25,
    "R03": 10,
    "R04": 10,
    "R05": 15,
    "R06": 25,
    "R07": 20,
    "R08": 5,
    "R09": 30,
    "R10": 30,
}

SEGMENTED_LABEL_MIN_LENGTH = 16
SEGMENTED_LABEL_MIN_HYPHENS = 2
DIGIT_HEAVY_MIN_DIGITS = 4
DIGIT_HEAVY_MIN_FRACTION = 0.25
NUMERIC_LABEL_MIN_LENGTH = 6
LABEL_MIN_LETTER_DIGIT_TRANSITIONS = 3
LABEL_MIN_CONSONANT_RUN = 7

SUSPICIOUS_SCORE_THRESHOLD = 30
HIGH_RISK_SCORE_THRESHOLD = 60
MAX_RISK_SCORE = 100

# Keys are lowercase brand tokens. Values contain normalized registered domains.
BRAND_REFERENCE_DOMAINS: dict[str, frozenset[str]] = {
    "apple": frozenset({"apple.com"}),
    "google": frozenset({"google.com"}),
    "microsoft": frozenset({"microsoft.com"}),
    "paypal": frozenset({"paypal.com"}),
}
