import pandas as pd
import pytest

import stage3_legit
import stage3_round2


def test_round2_keeps_hostname_sets_out_of_pooled_fpr_but_reports_them(monkeypatch):
    monkeypatch.setattr(stage3_round2, "MIN_PHISHING", 1)
    monkeypatch.setattr(stage3_round2, "MIN_LEGITIMATE", 1)
    rows = pd.DataFrame({"source": ["a", "a", "b", "good", "good", "deep_links", "gsa_hosts"],
                         "label": [0, 0, 0, 1, 1, 1, 1]})
    result = stage3_round2.measure(rows, pd.Series([True, False, True, True, False, True, True]))
    assert (result["fp"], result["tn"], result["fpr_pooled"]) == (1, 1, 0.5)
    assert result["recall_macro"] == 0.75
    assert result["recall_pooled"] == pytest.approx(2 / 3)
    assert result["fpr_by_source"]["gsa_hosts"] == 1


def test_round2_refuses_to_overwrite_results(tmp_path):
    with pytest.raises(SystemExit, match="already exist"):
        stage3_round2.run(tmp_path)


@pytest.mark.parametrize("url,tag", [
    ("https://a.b.example.com/", "complex_subdomain"),
    ("https://example.github.io/", "cloud_hosted"),
    ("https://example.com/one/two", "deep_link"),
    ("https://example.com/?q=1", "query"),
    ("https://xn--bcher-kva.example/", "international"),
    ("https://one-two-three.example/", "unusual_hostname"),
])
def test_legitimate_categories(url, tag):
    assert tag in stage3_legit.categories(url)
    assert stage3_legit.categories("https://www.example.com/") == set()
