import pandas as pd
import pytest

from evaluate_all import predict, run, same, summarize, with_scheme


def test_comparison_detects_any_difference():
    fresh = predict(pd.Series(["https://example.com/", "http://example.com/", "bad"]))
    assert same(fresh, fresh.astype({"risk_score": "string"})) == 0
    assert same(fresh, fresh.assign(rule_ids=["none", "R09", "none"])) == 1


def test_single_class_datasets_leave_the_other_rates_undefined():
    rows = pd.DataFrame({"dataset": "a", "kind": "b", "URL": ["https://one.example/", "https://two.example/"], "label": 1,
                         "group_id": ["x", "y"]})
    row = summarize(pd.concat([rows, predict(rows.URL)], axis=1)).iloc[0]
    assert (row.tn, row.fp, row.fpr) == (2, 0, 0)
    assert row.recall is None and row.recall_interval is None


def test_existing_scheme_is_kept():
    assert with_scheme(pd.Series(["a.example", "//b.example", "http://c.example"])).tolist() == [
        "https://a.example", "https://b.example", "http://c.example"]


def test_evaluation_refuses_to_overwrite(tmp_path):
    with pytest.raises(SystemExit, match="already exist"):
        run(tmp_path)
