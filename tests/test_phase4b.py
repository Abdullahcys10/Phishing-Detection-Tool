from pathlib import Path
from tempfile import TemporaryDirectory

import pandas as pd
import pytest

import config
import phase4b
from dataset_utils import assign_partitions, load_dataset
from detector import analyze_url_baseline, analyze_url_phase4b


@pytest.mark.parametrize(("label", "match"), [
    ("abc-def-ghijklmn", True), ("abc-def-ghijklm", False),
    ("abcdefghijkl1234", True), ("abcdefghijklm1234", False),
    ("ab123", False), ("123456", False), ("a1234-test-case5", True),
    ("équipe-service-2024", False),
])
def test_new_rule_matches_discovery_definition_and_scores_once(label, match):
    url = f"https://{label}.org/"
    before, after = analyze_url_baseline(url), analyze_url_phase4b(url)
    assert before["error"] is after["error"] is None
    assert before["rules_checked"] == 8 and after["rules_checked"] == 9
    rules = [r for r in after["triggered_rules"] if r["rule_id"] == "R09"]
    assert len(rules) == int(match)
    assert after["risk_score"] == min(100, before["risk_score"] + 30 * int(match))
    measurements = pd.DataFrame([phase4b.lexical_measurements(url)])
    assert bool(phase4b.candidate_masks(measurements)["digit_heavy_or_long_segmented"].iloc[0]) == match
    if rules:
        assert rules[0]["explanation"] and rules[0]["weight"] == 30
    if label == "a1234-test-case5":
        assert "hyphens" in rules[0]["explanation"] and "digits" in rules[0]["explanation"]


@pytest.mark.parametrize("url", [
    "http://192.0.2.1/", "https://a1234-test-case5.internal/",
    "https://a1234-test-case5.example.org/catalog/12345678?x=a-b-c",
    "https://a1234-test-case5@www.example.org:443/", "ftp://example.org/",
])
def test_scope_validation_and_baseline_compatibility(url):
    old, new = analyze_url_baseline(url), analyze_url_phase4b(url)
    assert {k: v for k, v in new.items() if k != "rules_checked"} == {
        k: v for k, v in old.items() if k != "rules_checked"
    }


def test_r09_configuration_is_independent_of_baseline(monkeypatch):
    monkeypatch.setattr(config, "SEGMENTED_LABEL_MIN_LENGTH", 32)
    assert not analyze_url_phase4b("https://abcd-efg-hijklmn.org")["triggered_rules"]
    monkeypatch.setitem(config.RULE_WEIGHTS, "R09", 15)
    assert analyze_url_phase4b("https://abcd1234.org")["risk_score"] == 15
    assert analyze_url_baseline("https://abcd1234.org")["risk_score"] == 0


def test_outer_and_inner_domain_groups_are_disjoint(monkeypatch):
    with TemporaryDirectory() as directory:
        source = Path(directory) / "fixture.csv"
        pd.DataFrame([(f"https://{host}.unit-{i}.org/", label)
                      for i in range(80) for host, label in (("www", 0), ("app", 1))],
                     columns=["URL", "label"]).to_csv(source, index=False)
        monkeypatch.setattr(phase4b, "PHIUSIIL_HASH", phase4b.fingerprint(source))
        outer = assign_partitions(load_dataset(source)[0], 42)
        old_test = set(outer.loc[outer.partition.eq("test"), "group_id"])
        discovery = phase4b.development_rows(source, "explore")
        validation = phase4b.development_rows(source, "validation")
        assert not discovery.empty and not validation.empty
        assert set(discovery.group_id).isdisjoint(validation.group_id)
        assert old_test.isdisjoint(discovery.group_id) and old_test.isdisjoint(validation.group_id)
        assert len(discovery) + len(validation) == outer.partition.eq("development").sum()


@pytest.mark.parametrize("stage", ["explore", "validation", "external"])
def test_every_stage_refuses_to_overwrite_existing_results(monkeypatch, capsys, stage):
    with TemporaryDirectory() as directory:
        dataset = Path(directory) / "new.csv"
        dataset.write_text("URL,label", encoding="utf-8")
        external = "external-" + phase4b.fingerprint(dataset)[:16]
        archive = Path(directory) / {"explore": "candidates.csv", "validation": "validation/paired_records.csv",
                                     "external": f"{external}/paired_records.csv"}[stage]
        archive.parent.mkdir(exist_ok=True)
        archive.write_text("archived", encoding="utf-8")
        for name in ("development_rows", "independent_rows"):
            monkeypatch.setattr(phase4b, name, lambda *args: pytest.fail("Evaluation started"))
        monkeypatch.setattr("sys.argv", ["phase4b.py", stage, "--dataset", str(dataset), "--output", directory])
        with pytest.raises(SystemExit) as stopped:
            phase4b.main()
        assert stopped.value.code == 2 and "already exist" in capsys.readouterr().err
        assert archive.read_text(encoding="utf-8") == "archived"


def test_external_corpus_overlap_and_paired_comparison(monkeypatch):
    with TemporaryDirectory() as directory:
        folder = Path(directory)
        reference = folder / "reference.csv"
        reference.write_text("URL,label\nhttps://shop.example.org,1\n", encoding="utf-8")
        monkeypatch.setattr(phase4b, "PHIUSIIL_HASH", phase4b.fingerprint(reference))
        external = folder / "external.csv"
        external.write_text("URL,label\nhttps://WWW.EXAMPLE.ORG/path,1\n"
                            "https://abc1234.net/,0\nbad-input,0\n", encoding="utf-8")
        with pytest.raises(ValueError, match="different corpus"):
            phase4b.independent_rows(reference, reference)
        rows, audit = phase4b.independent_rows(external, reference)
        assert audit["overlapping_rows_excluded"] == 1 and len(rows) == 2
        phase4b.compare(rows, folder / "results", "external", external, audit)
        comparisons = pd.read_csv(folder / "results" / "paired_records.csv")
        assert set(comparisons.source_record) == {2, 3}
        assert comparisons.groupby("profile").valid.sum().eq(1).all()
        scores = comparisons.loc[comparisons.valid].set_index("profile").risk_score
        assert scores.to_dict() == {"improved": 30, "baseline": 0}
