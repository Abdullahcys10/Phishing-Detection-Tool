from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import pandas as pd
import pytest

from dataset_utils import assign_partitions, load_dataset, select_sample
from detector import analyze_url_baseline
from evaluate import metrics, run, score_urls


@pytest.fixture
def workspace():
    with TemporaryDirectory() as directory:
        yield Path(directory)


def make_pool():
    rows = pd.DataFrame({
        "URL": [f"https://dept{part}.example-{i}.org/{part}" for i in range(100) for part in (0, 1)],
        "label": [0, 1] * 100,
        "source_record": range(1, 201),
    })
    return assign_partitions(rows, 42)


def test_cleaning_counts_and_exclusion_reasons(workspace):
    path = workspace / "data.csv"
    pd.DataFrame([
        ("https://example.com/", "0"), (" https://example.com/ ", "0"),
        ("https://example.net/", "0"), ("https://example.net/", "1"),
        ("https://example.net/", "1"), ("", "1"), ("test", ""), ("other", "2"),
        ("https://example.org/", "1"),
    ], columns=["URL", "label"]).assign(unused=999).to_csv(path, index=False)
    clean, audit, q = load_dataset(path)
    assert clean[["source_record", "label"]].values.tolist() == [[1, 0], [9, 1]]
    assert "unused" not in clean
    assert q["original_phishing"] == 3
    assert q["original_legitimate"] == 4
    assert q["duplicate_excess_rows_including_conflicts"] == 3
    assert q["conflicting_url_groups"] == 1
    assert q["removed_by_reason"] == {
        "conflicting_labels": 3, "duplicate": 1, "missing_url": 1,
        "missing_label": 1, "unsupported_label": 1,
    }
    assert len(audit) + len(clean) == q["loaded"]


@pytest.mark.parametrize("content", ["", "URL,label\n", "url,class\nx,0", "URL,label\nx,x",
                                    'URL,label\n"unterminated,0\n'])
def test_empty_or_malformed_csv(workspace, content):
    path = workspace / "data.csv"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ValueError):
        load_dataset(path)


def test_missing_dataset(workspace):
    with pytest.raises(FileNotFoundError, match="Dataset CSV is missing"):
        load_dataset(workspace / "missing.csv")


def test_domain_split_and_sampling_are_reproducible():
    pool = make_pool()
    assert pool.groupby("group_id").partition.nunique().max() == 1
    assert pool.groupby("group_id").size().eq(2).all()
    assert set(pool.loc[pool.partition.eq("development"), "URL"]).isdisjoint(
        pool.loc[pool.partition.eq("test"), "URL"])
    sample = select_sample(pool, 20, 42)
    expected = {("development", 0): 16, ("development", 1): 16, ("test", 0): 4, ("test", 1): 4}
    assert sample.groupby(["partition", "label"]).size().to_dict() == expected
    pd.testing.assert_frame_equal(select_sample(pool.sample(frac=1, random_state=4), 20, 42), sample)
    pd.testing.assert_frame_equal(select_sample(pool, 20, 42, True), sample.loc[sample.partition.eq("development")])
    pd.testing.assert_frame_equal(select_sample(pool, None, 42), pool)
    again = assign_partitions(pool[["URL", "label", "source_record"]], 42)
    pd.testing.assert_frame_equal(again, pool)
    with pytest.raises(ValueError, match="eligible URLs"):
        select_sample(pool, 300, 42)


def test_rejections_retained_and_only_url_passed_to_detector():
    rows = pd.DataFrame({"source_record": [1, 2], "URL": ["https://example.org", "ftp://example.org"],
                         "label": [1, 0]})
    pool = assign_partitions(rows, 42)
    with patch("evaluate.analyze_url", wraps=analyze_url_baseline) as engine:
        records = score_urls(pool)
    assert [call.args for call in engine.call_args_list] == [(url,) for url in rows.URL]
    assert records.valid.tolist() == [True, False]
    assert records.loc[1, "validation_error"] == pool.loc[1, "validation_error"]
    assert pd.isna(records.loc[1, "risk_score"])
    assert pd.isna(records.loc[1, "flagged_30"])
    assert metrics(records, 30)["evaluated"] == 1
    assert metrics(records, 30)["selected"] == 2


def test_positive_class_thresholds_and_metrics():
    rows = pd.DataFrame({"label": [0, 0, 0, 0, 1, 1, 1], "risk_score": [29, 30, 59, 60, 30, 29, 0],
                         "valid": True})
    m = metrics(rows, 30)
    assert m["confusion_matrix"] == [[2, 1], [1, 3]]
    assert m["precision"] == m["recall"] == m["f1"] == .75
    assert m["accuracy"] == pytest.approx(5 / 7)
    assert m["fnr"] == .25 and m["fpr"] == pytest.approx(1 / 3)
    assert metrics(rows, 60)["confusion_matrix"] == [[3, 0], [3, 1]]
    strict = metrics(rows, 60)
    assert strict["precision"] == 1 and strict["recall"] == .25
    assert strict["f1"] == pytest.approx(.4)


def test_undefined_rates_and_empty_scored_partition():
    rows = pd.DataFrame({"label": [0], "risk_score": [10], "valid": [True]})
    m = metrics(rows, 30)
    assert m["precision"] is None and m["fpr"] is None
    assert m["recall"] == 0 and m["f1"] == 0
    m = metrics(rows.assign(valid=False), 30)
    assert m["confusion_matrix"] == [[0, 0], [0, 0]]
    assert all(m[key] is None for key in ("accuracy", "precision", "recall", "f1", "fpr", "fnr"))


def test_pipeline_exports_figures_and_auditable_records(workspace):
    path = workspace / "fixture.csv"
    pool = make_pool()
    pool.loc[:, ["URL", "label"]].to_csv(path, index=False)
    output = workspace / "out"
    summary = run(path, output, per_class=5)
    assert summary["selected"] == summary["scored"] == 10
    assert summary["figure_partition"] == "test"
    assert len(summary["metrics"]) == 4
    files = list(output.glob("*.png"))
    assert len(files) == 4
    assert all(p.read_bytes().startswith(b"\x89PNG") for p in files)
    predictions = pd.read_json(output / "predictions.jsonl", lines=True)
    assert predictions.source_record.is_unique
    assert predictions.valid.all()
    assert "URL" not in predictions
    assert (output / "report.md").is_file()
