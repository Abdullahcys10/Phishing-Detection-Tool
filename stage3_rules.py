"""Experimental Stage 3 rules. The frozen R01-R10 detector does not use this module."""

from dataclasses import replace
import re
from unicodedata import combining, name, normalize

import idna

from detector import SETTINGS, check_domain_structure, check_label_sequences


# Brand -> registered names that belong to it. See STAGE3_PROTOCOL.md for how the list was fixed.
BRANDS = {
    "microsoft": {"microsoftonline"}, "apple": set(), "google": {"googleapis", "googleusercontent", "googlevideo"},
    "linkedin": set(), "amazon": {"amazonaws"}, "youtube": set(), "dropbox": {"dropboxusercontent"},
    "paypal": {"paypalobjects"},
}
LONG_BRANDS = [brand for brand in BRANDS if len(brand) >= 6]  # "apple" occurs inside ordinary words.
DIGITS = [str.maketrans("013457", "o" + one + "east") for one in "il"]
LOOKALIKES = str.maketrans("аеорсухіјѕԁһӏкмтвнαορνικτ", "aeopcyxijsdhlkmtbhaopvikt")
DOUBLE_ENCODED = re.compile(r"%25[0-9a-f]{2}", re.IGNORECASE)
ENCODED_ALNUM = re.compile(r"%(?:3[0-9]|[46][1-9a-f]|[57][0-9a])", re.IGNORECASE)


def subdomain_labels(f):
    return [label for label in f.subdomain.split(".") if label and not label.startswith("xn--")] if f.registered_domain else []


def subdomain_patterns(f):
    """Apply the frozen R09 and R10 checks to each subdomain label."""
    labels = [replace(f, domain_label=label) for label in subdomain_labels(f)]
    return any(check_domain_structure(x).detected or check_label_sequences(x, SETTINGS).detected for x in labels)


def longest_subdomain(f):
    return max(map(len, subdomain_labels(f)), default=0)


def embedded_domain(f):
    labels = subdomain_labels(f)
    return any(b in {"com", "net", "org"} and a != "www" for a, b in zip(labels, labels[1:]))


def embedded_domain_hyphen(f):
    return embedded_domain(f) or any(re.search(r"[^-]-(?:com|net|org)$", label) for label in subdomain_labels(f))


def owned(f):
    """The site uses the brand's own name, for example google.de."""
    return f.domain_label in BRANDS or any(f.domain_label in names for names in BRANDS.values())


def brand_in_subdomain(f):
    return not owned(f) and any(token in BRANDS for label in subdomain_labels(f) for token in label.split("-"))


def brand_joined(f):
    label = f.domain_label
    return bool(f.registered_domain) and not owned(f) and any(
        token != brand and (token.startswith(brand) or token.endswith(brand))
        for token in label.split("-") for brand in LONG_BRANDS)


def one_edit(a, b):
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    i = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
    return a[i + (len(a) >= len(b)):] == b[i + (len(b) >= len(a)):]


def brand_lookalike(f):
    if not f.registered_domain or owned(f):
        return False
    return any(one_edit(token, brand) or (token != brand and any(token.translate(digits) == brand for digits in DIGITS))
               for token in f.domain_label.split("-") for brand in LONG_BRANDS)


def brand_any(f):
    return brand_in_subdomain(f) or brand_joined(f) or brand_lookalike(f)


def decoded_labels(f):
    for label in f.hostname.split("."):
        if label.startswith("xn--"):
            try:
                yield idna.decode(label)
            except idna.IDNAError:
                continue


def homograph_brand(f):
    for label in decoded_labels(f):
        plain = "".join(c for c in normalize("NFKD", label) if not combining(c)).translate(LOOKALIKES)
        if any(token in BRANDS for token in plain.split("-")) or any(brand in plain for brand in LONG_BRANDS):
            return True
    return False


def homograph_mixed(f):
    for label in decoded_labels(f):
        scripts = {name(c, "").split(" ")[0] for c in label if c.isalpha()}
        if "LATIN" in scripts and scripts & {"CYRILLIC", "GREEK"}:
            return True
    return False


CANDIDATES = {
    "1 subdomain structure": {"patterns": subdomain_patterns, "length_16": lambda f: longest_subdomain(f) >= 16,
                              "length_24": lambda f: longest_subdomain(f) >= 24},
    "2 embedded domain": {"dotted": embedded_domain, "dotted_or_hyphen": embedded_domain_hyphen},
    "3 brand impersonation": {"subdomain": brand_in_subdomain, "joined": brand_joined,
                              "lookalike": brand_lookalike, "any": brand_any},
    "4 homograph": {"brand": homograph_brand, "mixed_script": homograph_mixed},
    "5 url encoding": {"double": lambda f: bool(DOUBLE_ENCODED.search(f.path)),
                       "alphanumeric": lambda f: bool(ENCODED_ALNUM.search(f.path)),
                       "either": lambda f: bool(DOUBLE_ENCODED.search(f.path) or ENCODED_ALNUM.search(f.path))},
}
WEIGHTS = (30, 15)
