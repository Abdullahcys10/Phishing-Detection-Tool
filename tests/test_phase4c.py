"""Offline fixtures for the external evaluation. All fixture hosts are synthetic."""

import csv
import gzip
import json
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
from xml.etree import ElementTree as ET
from zipfile import ZipFile

import pandas as pd
import pytest

import phase4b
import phase4c
import phase4c_sources as sources
from dataset_utils import assign_partitions
from evaluate import fingerprint


@pytest.fixture
def folder():
    with TemporaryDirectory() as temp:
        yield Path(temp)


def evidence(folder):
    stamp = "2026-01-02T12:30:00+00:00"
    p = folder / "online-valid.csv.gz"
    with gzip.open(p, "wt", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["url", "phish_id", "verified", "online", "submission_time", "verification_time"])
        for i, (url, verified, online, date) in enumerate([
            ("https://abc1234.net/app?q=1", "yes", "yes", stamp),
            ("HTTPS://Conflict.org:443/", "yes", "yes", stamp),
            ("https://ambiguous.org/r", "no", "yes", stamp),
            ("https://off.org/", "yes", "no", stamp),
            ("https://date.org/", "yes", "yes", "2027-01-01T00:00Z"),
            ("https://unknown.example/r", "yes", "yes", "2026-01-02"),
            ("http://screenable.org/a b", "yes", "yes", stamp),
            ("https://[:::]/", "yes", "yes", stamp),
        ], 1):
            w.writerow([url, i, verified, online, stamp, date])
    day = "2026-01-02"
    m = folder / f"mplus_topics_compressed_{day}.zip"
    root = ET.Element("health-topics", {"date-generated": "01/02/2026 02:35:04"})
    topic = ET.SubElement(root, "health-topic", id="1", language="Spanish")
    for url, org in [("https://healthy.org/resource?q=1", "Office"), ("https://skipped.org/", ""),
                     ("https://conflict.org", "Office"), ("https://ambiguous.org/r", "Office"),
                     ("https://HEALTHY.org:443/resource?q=1#appendix", "Office"),
                     ("https://shop.original.org/info", "Office")]:
        site = ET.SubElement(topic, "site", url=url, title="Sample resource")
        ET.SubElement(site, "information-category").text = "Education"
        ET.SubElement(site, "organization").text = org
    with ZipFile(m, "w") as z:
        z.writestr(f"mplus_topics_{day}.xml", ET.tostring(root))
    for source, url, path in (("phishtank", sources.PHISH_FEED, p),
                              ("medlineplus", "https://medlineplus.gov/xml/" + m.name, m)):
        meta = dict(source=source, url=url, file=path.name, retrieved_at=stamp, sha256=fingerprint(path))
        (folder / f"{source}.json").write_text(json.dumps(meta), encoding="utf-8")


def test_external_evaluation_evidence_overlap_coverage_and_paired_scores(folder, monkeypatch):
    def deny_network(*args, **kwargs):
        pytest.fail("An offline evaluation attempted a network connection")

    monkeypatch.setattr(socket.socket, "connect", deny_network)
    evidence(folder)
    reference = folder / "reference.csv"
    reference.write_text("URL,label\nhttps://www.original.org/,1\n", encoding="utf-8")
    monkeypatch.setattr(phase4b, "PHIUSIIL_HASH", fingerprint(reference))
    out = phase4c.run(folder, reference, folder / "results")
    ledger = pd.read_csv(out / "selection_ledger.csv")
    assert ledger.reason.value_counts().to_dict() == {
        "selected": 3, "conflicting_labels": 3, "duplicate": 1, "unconfirmed_or_offline": 2,
        "invalid_evidence_date": 2, "reference_overlap": 1, "unscreenable_group": 1,
        "incomplete_editorial_evidence": 1,
    }
    strata = json.loads((out / "strata.json").read_text())
    totals = {(r["profile"], r["threshold"]): r for r in strata if r["axis"] == "overall"}
    for cutoff in (30, 60):
        assert totals["baseline", cutoff]["confusion_matrix"] == [[1, 0], [1, 0]]
        assert totals["baseline", cutoff]["coverage"] == pytest.approx(2 / 3)
    assert totals["improved", 30]["confusion_matrix"] == [[1, 0], [0, 1]]
    assert totals["improved", 60]["precision"] is None
    ci = json.loads((out / "cluster_intervals.json").read_text())
    recall_gain = next(r for r in ci if r["metric"] == "recall" and r["quantity"] == "improved_minus_baseline")
    assert recall_gain["lower"] == recall_gain["upper"] == 1
    assert 0 < recall_gain["usable_replicates"] < 5000  # Some draws have only the unscorable group.
    med = next(r for r in strata if r["axis"] == "source" and r["level"] == "medlineplus")
    assert med["recall"] is None and med["coverage"] == 1
    assert {r["level"] for r in strata if r["axis"] == "query"} == {"present", "unparsed"}
    assert "URLs across" in (out / "report.md").read_text(encoding="utf-8")
    assert "http://screenable.org" not in (out / "report.md").read_text(encoding="utf-8")
    assert all((out / name).read_bytes().startswith(b"\x89PNG") for name in
               ("operating_points.png", "score_distributions.png"))
    audit = json.loads((out / "comparison.json").read_text())["audit"]
    assert audit["sources"]["medlineplus"]["terms"] and audit["frozen"] == phase4c.FROZEN
    with pytest.raises(FileExistsError):
        phase4c.run(folder, reference, folder / "results")


def test_group_first_selection_is_order_and_score_independent():
    frame = pd.DataFrame([
        dict(URL=f"https://{domain}.org/path/{i}?source=fixture", label=1, source="medlineplus",
             publisher_id=domain, record=record, reason="")
        for record, (domain, i) in enumerate([("many", i) for i in range(12)] +
                                             [("few", 0), ("few", 1), ("one", 0)], 1)])
    _, first = phase4c.select(frame, set(), target=4)
    _, second = phase4c.select(frame.sample(frac=1, random_state=17), set(), target=4)
    assert set(first.URL) == set(second.URL)
    assert sorted(first.groupby("group_id").size()) == [1, 1, 2]


def test_rejected_path_cannot_bypass_reference_group():
    known = set(assign_partitions(pd.DataFrame({"URL": ["https://known.org/"]}), 42).group_id)
    rows = pd.DataFrame([dict(URL="https://sub.known.org/has space", label=0, source="phishtank",
                              publisher_id="42", record=1, reason="")])
    ledger, selected = phase4c.select(rows, known)
    assert selected.empty and ledger.reason.tolist() == ["reference_overlap"]


def test_rejects_archive_substitution_and_inconsistent_dates(folder):
    evidence(folder)
    metadata = folder / "medlineplus.json"
    meta = json.loads(metadata.read_text())
    path = folder / meta["file"]
    meta["retrieved_at"] = "2020-01-01T00:00:00Z"
    with pytest.raises(ValueError, match="date"):
        list(sources.medlineplus_rows(path, meta))
    path.write_bytes(b"wrong contents")
    with pytest.raises(ValueError, match="digest"):
        sources.snapshot(folder, "medlineplus")
    meta["file"] = "../outside.zip"
    metadata.write_text(json.dumps(meta))
    with pytest.raises(ValueError, match="provenance"):
        sources.snapshot(folder, "medlineplus")


def test_refuses_unfrozen_engine_or_reference(folder, monkeypatch):
    p = folder / "other.csv"
    p.write_text("URL,label\nhttps://original.org,1\n")
    with pytest.raises(ValueError, match="original PhiUSIIL"):
        phase4c.reference_groups(p)
    monkeypatch.setitem(phase4c.FROZEN, "detector.py", "changed")
    with pytest.raises(ValueError, match="detector.py"):
        phase4c.check_freeze()


def test_collector_rejects_nonpublisher_redirects(monkeypatch):
    class Redirect:
        is_redirect = True
        headers = {"Location": "https://untrusted.example/archive"}

    called = []

    def redirect(url, **kwargs):
        called.append(url)
        assert kwargs["allow_redirects"] is False
        return Redirect()

    monkeypatch.setattr(sources.requests, "get", redirect)
    with pytest.raises(ValueError, match="publisher redirect"):
        sources.publisher_get(sources.PHISH_FEED, {"data.phishtank.com"})
    assert called == [sources.PHISH_FEED]
