import gzip
import json
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from zipfile import ZipFile

import pandas as pd
import pytest

import phase4e as evaluation
from phase4e_report import compare_pairs
from phase4e_sources import directory_records, endpoint, metadata, read_rows, SOURCES
from evaluate import fingerprint


@pytest.fixture
def folder():
    with TemporaryDirectory() as tmp:
        yield Path(tmp)


def write_meta(folder, source, contents, revision=None):
    name, terms = SOURCES[source]
    path = folder / name
    path.write_bytes(contents)
    meta = dict(source=source, file=name, url=endpoint(source, revision), revision=revision, terms=terms,
                sha256=fingerprint(path), retrieved_at="2026-12-02T12:00:00Z",
                published="2026-12-01T00:00:00Z" if revision else None)
    (folder / f"{source}.meta.json").write_text(json.dumps(meta))
    return meta


def test_offline_run_screens_previous_groups_and_pairs_actual_profiles(folder, monkeypatch):
    def deny(*args, **kwargs):
        pytest.fail("An evaluated URL was resolved or visited")

    monkeypatch.setattr(socket.socket, "connect", deny)
    monkeypatch.setattr(socket, "getaddrinfo", deny)
    new = folder / "inputs"
    new.mkdir()
    write_meta(new, "openphish", b"https://a1b2.org/\nhttps://old.example.org/new\n"
               b"https://dev.net/x\nhttps://both.net/\nhttps://ambiguous.net/s\n"
               b"https://unscored.net/has space\n", "a"*40)
    sites = [dict(name="Alpha Beta", url="https://ab.net/login?next=/search", domains=["ab.net"], difficulty="easy"),
             dict(name="Ambiguous", url="https://ambiguous.net/s", domains=["ambiguous.net"], difficulty="easy"),
             dict(name="Third party", url="https://outside.org/", domains=["ab.net"], difficulty="medium")]
    write_meta(new, "jdm", json.dumps(sites).encode(), "b"*40)
    (new / "unavailable.json").write_text(json.dumps({s: {"status": 404} for s in ("phishtank","twofa","firefox")}))
    def groups(hosts):
        return set(evaluation.assign_partitions(pd.DataFrame({"URL": ["https://"+h for h in hosts]}),42).group_id)
    monkeypatch.setattr(evaluation.phase4c, "reference_groups", lambda _: groups(["dev.net","both.net"]))
    monkeypatch.setattr(evaluation, "earlier_external_groups", lambda _: groups(["example.org","both.net"]))
    result = evaluation.run([new], folder / "results", new / "jdm.json", folder)
    counts = pd.read_csv(result / "quality.csv").groupby("reason").records.sum()
    assert counts.to_dict() == dict(selected=3, conflicting_labels=2, both_prior_corpora=1,
                                    phase4c_overlap=1, phiusiil_overlap=1, insufficient_directory_evidence=1)
    measures = json.loads((result / "metrics.json").read_text())
    m = next(r for r in measures if r["axis"]=="overall" and r["profile"]=="phase4d" and r["threshold"]==30)
    assert m["confusion_matrix"] == [[1,0],[0,1]] and m["coverage"] == pytest.approx(2/3)
    assert (result / "confusion_matrices.png").read_bytes().startswith(b"\x89PNG")
    assert "https://a1b2.org/" not in (result / "report.md").read_text(encoding="utf-8")
    pairs = json.loads((result / "paired_changes.json").read_text())
    change = next(r for r in pairs if r["label"]==0 and r["threshold"]==30)
    assert change["added"] == change["paired"] == 1 and change["lower"] is None
    later = evaluation.timestamp("2026-12-01T03:00:00Z")
    ledger, _ = evaluation.prepare([new], new/"jdm.json", folder, later)
    assert set(ledger.loc[ledger.label.eq(0),"reason"]) == {"feed_published_before_cutoff"}


def test_source_evidence_requires_literal_service_links(folder):
    path = folder / "fixture.zip"
    entry = {"Named Service": {"domain":"service.org","tfa":["totp"],"documentation":"https://docs.service.org/auth",
                               "recovery":"https://service.org.attacker.example/recovery"}}
    with ZipFile(path, "w") as z:
        z.writestr("repo/entries/s/service.org.json", json.dumps(entry))
    assert [r[3] for r in directory_records("twofa", path)] == [True, False]
    data = [{"recordType":"engine","base":{"name":"Library","urls":{"search":{"base":url}}}}
            for url in ("https://library.org/search", "https://library.org/?q={searchTerms}")]
    path = folder/"search.json"
    path.write_text(json.dumps({"data":data}))
    assert [r[3] for r in directory_records("firefox",path)] == [True, False]


def test_integrity_and_freshness(folder, monkeypatch):
    meta = write_meta(folder,"openphish",b"https://fictional.example/\n","c"*40)
    path,_ = metadata(folder,"openphish")
    path.write_text("changed")
    with pytest.raises(ValueError,match="hash"):
        metadata(folder,"openphish")
    phish = folder/"online.csv.gz"
    phish.write_bytes(gzip.compress(("url,phish_id,verified,online,submission_time,verification_time\n"
        "https://fictional.test/x,1,yes,yes,2026-11-01T00:00Z,2026-11-02T00:00Z\n").encode()))
    assert next(read_rows("phishtank",phish,meta,evaluation.AFTER_4C))["reason"] == "verified_before_cutoff"
    monkeypatch.setattr(evaluation,"FROZEN_4D","changed")
    with pytest.raises(ValueError,match="archived Phase 4D"):
        evaluation.freeze()


def test_numeric_and_abbreviation_strata_and_no_change_bounds():
    def flags(url, name):
        return evaluation.characteristics(SimpleNamespace(URL=url,field="url",publisher_id=name,label=1))
    assert flags("https://123456.org/app", "Service")["r10_pattern"]=="numeric"
    assert flags("https://abc.net/login?next=/", "Alpha Beta Center")["abbreviation"]=="service-name supported"
    assert flags("https://xy.net/search?q=1","Service")["abbreviation"]=="short letters (2-4)"
    frame=pd.DataFrame([dict(label=1,group_id=group,source_record=i,profile=profile,risk_score=0)
                        for i,group in enumerate(["a","a","b"]) for profile in ("phase4b","phase4d")])
    delta=compare_pairs(frame,30,1)
    assert delta["paired"]==3 and delta["groups"]==2 and delta["affected_groups"]==0
    assert delta["upper"] is None and delta["group_upper"]==pytest.approx(1-.05**.5)
