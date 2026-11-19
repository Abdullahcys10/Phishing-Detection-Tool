"""Collect only fixed publisher endpoints. Offline readers never dereference record URLs."""

import argparse
import bz2
from datetime import datetime, timezone
from hashlib import sha256
import json
import gzip
from pathlib import Path
import re
from urllib.parse import urlsplit
from zipfile import ZipFile
from tempfile import TemporaryDirectory

from requests import RequestException

from phase4c_sources import PHISH_FEED, phishtank_rows, publisher_get, timestamp
from url_features import parse_url, URLValidationError


SOURCES = {
    "phishtank": ("online-valid.csv.gz", "https://phishtank.org/terms.php"),
    "openphish": ("openphish.txt", "https://openphish.com/terms.html"),
    "jdm": ("jdm.json", "https://github.com/jdm-contrib/jdm/blob/master/LICENSE"),
    "twofa": ("twofa.zip", "https://2fa.directory/api/"),
    "firefox": ("search.json", "https://firefox-source-docs.mozilla.org/toolkit/search/SearchEngineConfiguration.html"),
}
REPOS = {"jdm": ("jdm-contrib/jdm", "master"), "twofa": ("2factorauth/twofactorauth", "master"),
         "openphish": ("openphish/public_feed", "main")}
FIREFOX = "https://firefox.settings.services.mozilla.com/v1/buckets/main/collections/search-config-v2/records"


def endpoint(source, rev=None):
    if source == "phishtank":
        return PHISH_FEED
    if source == "firefox":
        return FIREFOX
    if not re.fullmatch(r"[a-f0-9]{40}", rev or ""):
        raise ValueError("A full publisher commit SHA is required")
    repo, _ = REPOS[source]
    if source == "twofa":
        return f"https://codeload.github.com/{repo}/zip/{rev}"
    name = "_data/sites.json" if source == "jdm" else "feed.txt"
    return f"https://raw.githubusercontent.com/{repo}/{rev}/{name}"


def collect_one(folder, source):
    name, terms = SOURCES[source]
    rev = published = None
    if source in REPOS:
        repo, branch = REPOS[source]
        commit = publisher_get(f"https://api.github.com/repos/{repo}/commits/{branch}",
                               {"api.github.com"}).json()
        rev, published = commit["sha"], commit["commit"]["committer"]["date"]
    url = endpoint(source, rev)
    hosts = {urlsplit(url).netloc}
    if source == "phishtank":
        hosts.update(["cdn.phishtank.com", "data.phishtank.org"])
    try:
        response = publisher_get(url, hosts)
    except RequestException as exc:
        if source != "phishtank" or getattr(exc.response, "status_code", None) != 404:
            raise
        url = PHISH_FEED.removesuffix(".gz") + ".bz2"
        name = "online-valid.csv.bz2"
        response = publisher_get(url, hosts)
    data = response.content
    if source == "phishtank" and not data.startswith(b"BZh" if name.endswith(".bz2") else b"\x1f\x8b"):
        raise ValueError("Expected a PhishTank archive")
    (folder / name).write_bytes(data)
    meta = dict(source=source, file=name, url=url, revision=rev, published=published,
                last_modified=response.headers.get("Last-Modified"), terms=terms,
                sha256=sha256(data).hexdigest(), retrieved_at=datetime.now(timezone.utc).isoformat())
    (folder / f"{source}.meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(source, len(data), flush=True)


def collect(parent):
    folder = parent / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    folder.mkdir(parents=True, exist_ok=False)
    failures = {}
    for source in SOURCES:
        try:
            collect_one(folder, source)
        except RequestException as exc:
            failures[source] = dict(error=type(exc).__name__, status=getattr(exc.response, "status_code", None))
            print(source, failures[source], flush=True)
    (folder / "unavailable.json").write_text(json.dumps(failures), encoding="utf-8")
    print(folder)


def metadata(folder, source):
    meta = json.loads((folder / f"{source}.meta.json").read_text(encoding="utf-8"))
    name, terms = SOURCES[source]
    url = endpoint(source, meta["revision"])
    if source == "phishtank" and meta["file"] == "online-valid.csv.bz2":
        name, url = meta["file"], PHISH_FEED.removesuffix(".gz") + ".bz2"
    path = folder / name
    if (meta["source"] != source or meta["file"] != name or meta["terms"] != terms
            or meta["url"] != url or not timestamp(meta["retrieved_at"])
            or sha256(path.read_bytes()).hexdigest() != meta["sha256"]):
        raise ValueError(f"Invalid publisher provenance or archive hash for {source}")
    if source in REPOS:
        published = timestamp(meta["published"])
        if not published or published > timestamp(meta["retrieved_at"]):
            raise ValueError(f"Inconsistent publisher revision time for {source}")
    return path, meta


def bound_link(url, domains):
    if not isinstance(url, str) or any(c in url for c in "{}<>") or url.startswith("//"):
        return False
    try:
        f = parse_url(url)
    except URLValidationError:
        return False
    return not f.has_userinfo and any(f.hostname == d or f.hostname.endswith("." + d)
                                      for d in domains if d)


def directory_records(source, path):
    if source == "jdm":
        for item in json.loads(path.read_text(encoding="utf-8")):
            for key, url in item.items():
                if key == "url" or re.fullmatch("url_[a-zA-Z_-]+", key):
                    ok = (bool(item.get("name")) and item.get("difficulty") in {"easy", "medium", "hard", "limited"}
                          and bound_link(url, item.get("domains", [])))
                    yield item.get("name", ""), key, url, ok
    elif source == "twofa":
        with ZipFile(path) as archive:
            for name in sorted(archive.namelist()):
                if not re.fullmatch(r"[^/]+/entries/[^/]+/[^/]+\.json", name):
                    continue
                for service, item in json.loads(archive.read(name)).items():
                    domains = [item["domain"], *item.get("additional-domains", [])]
                    for field in ("url", "documentation", "recovery"):
                        if field in item:
                            url = item[field]
                            ok = bool(service and item.get("tfa")) and bound_link(url, domains)
                            yield service, field, url, ok
    else:
        for item in json.loads(path.read_text(encoding="utf-8"))["data"]:
            if item.get("recordType") != "engine":
                continue
            base = item["base"]
            search = base.get("urls", {}).get("search", {})
            url = search.get("base", "")
            # Literal vendor-designated GET destination. Do not synthesize a browser query.
            ok = (bool(base.get("name")) and isinstance(url, str) and url.startswith(("http://", "https://"))
                  and not re.search("[{}<>]", url) and search.get("method", "GET") == "GET")
            yield base["name"], "search_endpoint", url, ok


def read_rows(source, path, meta, cutoff):
    if source == "phishtank":
        if path.suffix == ".bz2":
            with TemporaryDirectory() as temp:
                converted = Path(temp) / "feed.csv.gz"
                converted.write_bytes(gzip.compress(bz2.decompress(path.read_bytes())))
                yield from read_rows(source, converted, meta, cutoff)
            return
        for row in phishtank_rows(path, meta):
            if not row["reason"] and timestamp(row["observed"]) <= cutoff:
                row["reason"] = "verified_before_cutoff"
            yield row
    elif source == "openphish":
        for i, line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
            yield dict(URL=line.strip(), source=source, label=0, record=i, publisher_id=str(i),
                       observed=meta["published"], field="community_feed",
                       reason="" if line.strip().lower().startswith(("http://", "https://")) else "missing_explicit_url")
    else:
        for i, (name, field, url, ok) in enumerate(directory_records(source, path), 1):
            yield dict(URL=url if isinstance(url, str) else "", source=source, label=1, record=i,
                       publisher_id=name, field=field, observed=meta["published"] or meta["retrieved_at"],
                       reason="" if ok else "insufficient_directory_evidence")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=Path("datasets/raw/phase4e"))
    collect(parser.parse_args().parent)
