import pandas as pd
import pytest

from compphish_evaluate import analysis_sets, prepare, run


def test_preparation_keeps_every_record_and_maps_labels():
    rows = pd.DataFrame({"serial_number": list("123456"), "original_label": list("011110"),
                         "URL": ["https://good.example.com/", "https://bad.example.net/a", "https://bad.example.net/a",
                                 "https://used.org/x", "https://bad_host.example/", "https://used.org/"]})
    ready, overlap = prepare(rows, {"old": ["https://used.org/old"]})
    assert list(ready.status) == ["eligible", "eligible", "repeated", "eligible", "rejected", "eligible"]
    assert list(ready.label) == [1, 0, 0, 0, 0, 1]
    assert list(ready.overlap.ne("")) == [False, False, False, True, False, True]
    assert overlap.loc[overlap.match.eq("domain"), "records"].tolist() == [1, 1]
    assert {name: len(part) for name, part in analysis_sets(ready).items()} == {
        "complete eligible": 4, "strict domain-disjoint": 2, "strict, one per domain": 2}


def test_evaluation_refuses_to_run_twice(tmp_path):
    with pytest.raises(SystemExit, match="one run"):
        run(tmp_path)
