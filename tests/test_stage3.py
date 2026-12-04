import json

import pandas as pd
import pytest

from detector import analyze_url
from stage3_data import clusters
import stage3_run
from stage3_rules import CANDIDATES, LOOKALIKES, one_edit
from url_features import parse_url


@pytest.mark.parametrize(("candidate", "variant", "url", "hit"), [
    ("1 subdomain structure", "patterns", "https://a1b2c3d4.example.org/", True),
    ("1 subdomain structure", "patterns", "https://accounts.example.org/", False),
    ("1 subdomain structure", "length_16", "https://abcdefghijklmnop.example.org/", True),
    ("2 embedded domain", "dotted", "https://paypal.com.secure-login.net/", True),
    ("2 embedded domain", "dotted", "https://www.com.example.org/", False),
    ("2 embedded domain", "dotted_or_hyphen", "https://paypal-com.example.org/", True),
    ("3 brand impersonation", "subdomain", "https://login-microsoft.example.org/", True),
    ("3 brand impersonation", "subdomain", "https://www.google.de/", False),
    ("3 brand impersonation", "joined", "https://paypallogin.com/", True),
    ("3 brand impersonation", "joined", "https://microsoftonline.com/", False),
    ("3 brand impersonation", "joined", "https://pineapple.com/", False),
    ("3 brand impersonation", "lookalike", "https://paypa1.com/", True),
    ("3 brand impersonation", "lookalike", "https://paypal.co.uk/", False),
    ("4 homograph", "brand", "https://pаypal.com/", True),
    ("4 homograph", "brand", "https://bücher.com/", False),
    ("4 homograph", "mixed_script", "https://pаypal.com/", True),
    ("5 url encoding", "double", "https://example.com/a%252fb", True),
    ("5 url encoding", "alphanumeric", "https://example.com/%6Cogin", True),
    ("5 url encoding", "alphanumeric", "https://example.com/My%20File%2Fx", False),
])
def test_candidate_rules(candidate, variant, url, hit):
    assert bool(CANDIDATES[candidate][variant](parse_url(url))) == hit


def test_one_edit_means_exactly_one_change():
    assert all(one_edit("paypal", x) for x in ("paypa", "paypall", "paypai", "aypal"))
    assert not any(one_edit("paypal", x) for x in ("paypal", "payapl", "pay", "paypalxx"))
    assert len(LOOKALIKES) == 25


def test_experiments_only_add_points_to_the_frozen_baseline():
    rows = pd.DataFrame({"URL": ["https://example.org/", "https://a1b2c3d4.example.org/", "https://a1b2.org/"]})
    scored = stage3_run.score(rows)
    assert scored.base.tolist() == [analyze_url(url)["risk_score"] for url in rows.URL] == [0, 0, 30]
    rule = "1 subdomain structure|patterns"
    assert stage3_run.flags(scored, [(rule, 30)]).tolist() == [False, True, True]
    assert stage3_run.flags(scored, [(rule, 15)]).tolist() == [False, False, True]


def test_domains_sharing_a_campaign_template_join_one_cluster():
    rows = pd.DataFrame({"URL": ["https://secure-bank01.org/", "https://secure-bank02.net/", "https://example.com/"],
                         "group_id": ["a", "b", "c"]})
    joined = clusters(rows)
    assert joined[0] == joined[1] != joined[2]


def test_validation_cannot_be_scored_twice_or_after_changes(tmp_path):
    (tmp_path / "selection.json").write_text(json.dumps({"hashes": {}, "data": {}}), encoding="utf-8")
    with pytest.raises(SystemExit, match="changed after selection"):
        stage3_run.validate(tmp_path)
    (tmp_path / "validation.json").write_text("{}", encoding="utf-8")
    with pytest.raises(SystemExit, match="already scored"):
        stage3_run.validate(tmp_path)
