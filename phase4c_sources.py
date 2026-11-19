"""Publisher snapshot acquisition and label evidence for Phase 4C."""

import argparse
import csv
from datetime import datetime, timezone
import gzip
from hashlib import file_digest, sha256
import json
from pathlib import Path
import re
from urllib.parse import urljoin, urlsplit
from xml.etree import ElementTree
from zipfile import ZipFile

import requests


PHISH_FEED = "https://data.phishtank.com/data/online-valid.csv.gz"
NLM_PAGE = "https://medlineplus.gov/xml.html"
NLM_ARCHIVE = r"https://medlineplus\.gov/xml/mplus_topics_compressed_(\d{4}-\d{2}-\d{2})\.zip"
SOURCES = {
    "phishtank": {
        "documentation": "https://phishtank.org/developer_info.php",
        "terms": "https://phishtank.org/terms.php",
        "use": "Cisco terms apply. Retain raw feed and record-level outputs locally.",
        "label_evidence": "Community-verified and online in the downloaded feed.",
    },
    "medlineplus": {
        "documentation": NLM_PAGE,
        "selection": "https://medlineplus.gov/about/using/criteria/",
        "terms": "https://medlineplus.gov/about/using/usingcontent/",
        "use": "Attribute MedlinePlus.gov. Third-party content can have separate rights.",
        "label_evidence": "Exact resource link selected for a MedlinePlus health topic, with named organization and category.",
    },
}


def publisher_get(url, allowed_hosts):
    """Follow HTTPS redirects only between explicitly named publisher origins."""
    for _ in range(4):
        parts = urlsplit(url)
        if parts.scheme != "https" or parts.netloc not in allowed_hosts:
            raise ValueError("Unexpected publisher redirect")
        response = requests.get(url, headers={"User-Agent": "CYS502-PhishingURL-Evaluation/1.0"},
                                timeout=45, allow_redirects=False)
        if response.is_redirect:
            url = urljoin(url, response.headers["Location"])
            continue
        response.raise_for_status()
        return response
    raise ValueError("Too many publisher redirects")


def collect(parent):
    folder = parent / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    folder.mkdir(parents=True, exist_ok=False)
    for source in SOURCES:
        if source == "phishtank":
            url = PHISH_FEED
            hosts = {"data.phishtank.com", "cdn.phishtank.com", "data.phishtank.org"}
        else:
            hosts = {"medlineplus.gov"}
            page = publisher_get(NLM_PAGE, hosts)
            links = [urljoin(NLM_PAGE, href) for href in re.findall(r'href="([^"]+\.zip)"', page.text)]
            dated = sorted(link for link in links if re.fullmatch(NLM_ARCHIVE, link))
            if not dated:
                raise ValueError("No dated MedlinePlus Health Topic ZIP on the publisher index")
            url = dated[-1]
        response = publisher_get(url, hosts)
        payload = response.content
        if not payload.startswith(b"\x1f\x8b" if source == "phishtank" else b"PK"):
            raise ValueError(f"{source} did not supply the expected archive")
        name = url.rsplit("/", 1)[-1]
        (folder / name).write_bytes(payload)
        metadata = dict(source=source, url=url, file=name, sha256=sha256(payload).hexdigest(),
                        retrieved_at=datetime.now(timezone.utc).isoformat(),
                        last_modified=response.headers.get("Last-Modified"))
        (folder / f"{source}.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    return folder


def timestamp(value):
    try:
        dt = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    return dt if dt.utcoffset() is not None else None


def snapshot(folder, source):
    meta = json.loads((folder / f"{source}.json").read_text(encoding="utf-8"))
    url = meta["url"]
    valid_origin = url == PHISH_FEED if source == "phishtank" else re.fullmatch(NLM_ARCHIVE, url)
    if (not valid_origin or meta["source"] != source or not timestamp(meta["retrieved_at"])
            or meta["file"] != url.rsplit("/", 1)[-1]):
        raise ValueError(f"Invalid snapshot provenance for {source}")
    path = folder / meta["file"]
    with path.open("rb") as stream:
        digest = file_digest(stream, "sha256").hexdigest()
    if digest != meta["sha256"]:
        raise ValueError(f"Snapshot digest mismatch for {source}")
    return path, {**meta, **SOURCES[source]}


def phishtank_rows(path, meta):
    acquired = timestamp(meta["retrieved_at"])
    with gzip.open(path, "rt", encoding="utf-8-sig", newline="") as stream:
        rows = csv.DictReader(stream)
        required = {"url", "phish_id", "verified", "online", "submission_time", "verification_time"}
        if not required.issubset(rows.fieldnames or ()):
            raise ValueError("Missing PhishTank evidence columns")
        for i, row in enumerate(rows, 1):
            submitted, verified = timestamp(row["submission_time"]), timestamp(row["verification_time"])
            reason = ""
            if row["verified"] != "yes" or row["online"] != "yes":
                reason = "unconfirmed_or_offline"
            elif not re.fullmatch(r"[1-9][0-9]*", row["phish_id"] or ""):
                reason = "missing_record_id"
            elif not (submitted and verified and submitted <= verified <= acquired):
                reason = "invalid_evidence_date"
            yield dict(URL=row["url"] or "", label=0, source="phishtank", record=i,
                       publisher_id=row["phish_id"], observed=row["verification_time"],
                       submitted=row["submission_time"], verified=row["verified"], online=row["online"],
                       reason=reason)


def medlineplus_rows(path, meta):
    with ZipFile(path) as archive:
        day = re.fullmatch(NLM_ARCHIVE, meta["url"]).group(1)
        with archive.open(f"mplus_topics_{day}.xml") as stream:
            root = ElementTree.parse(stream).getroot()
    generated = datetime.strptime(root.get("date-generated", ""), "%m/%d/%Y %H:%M:%S").date()
    if (root.tag != "health-topics" or generated.isoformat() != day
            or generated > timestamp(meta["retrieved_at"]).astimezone(timezone.utc).date()):
        raise ValueError("Inconsistent MedlinePlus snapshot date or document type")
    i = 0
    for topic in root.findall("health-topic"):
        for site in topic.findall("site"):
            i += 1
            org = (site.findtext("organization") or "").strip()
            category = (site.findtext("information-category") or "").strip()
            evidence = topic.get("id") and site.get("title", "").strip() and org and category
            yield dict(URL=site.get("url", ""), label=1, source="medlineplus", record=i,
                       publisher_id=topic.get("id"), observed=day, organization=org,
                       resource_category=category, topic_language=topic.get("language"),
                       reason="" if evidence else "incomplete_editorial_evidence")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Fetch the two bulk publisher snapshots into a new UTC-dated folder.")
    parser.add_argument("--parent", type=Path, default=Path("datasets/raw/phase4c"))
    print(collect(parser.parse_args().parent))
