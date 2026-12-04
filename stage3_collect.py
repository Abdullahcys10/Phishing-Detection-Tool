"""Download published lists of legitimate URLs for Stage 3 development. Listed URLs are never visited."""

import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path

import requests


HEADERS = {"User-Agent": "url-research-dataset/1.0"}
GITHUB = {
    "gsa": ("GSA/federal-website-index", "data/site-scanning-target-url-list.csv", "CC0-1.0"),
    "apple": ("apple/password-manager-resources", "quirks/change-password-URLs.json", "MIT"),
}
QLEVER = "https://qlever.dev/api/wikidata"
# Platforms where anyone can publish a site.
CLOUD = ("github[.]io|gitlab[.]io|netlify[.]app|vercel[.]app|web[.]app|firebaseapp[.]com|pages[.]dev|workers[.]dev|"
         "herokuapp[.]com|azurewebsites[.]net|blogspot[.]com|wordpress[.]com|weebly[.]com|wixsite[.]com|"
         "amazonaws[.]com|cloudfront[.]net|neocities[.]org|webflow[.]io|appspot[.]com|fly[.]dev|onrender[.]com")
HOST = "^https?://[^/?#]*"
RARE = "|".join([HOST + "(" + CLOUD + ")", HOST + "(xn--|[^ -~])", HOST + "[0-9]{4}", HOST + "-[^/.]*-", "[?]"])
COMMON = "^https?://([^/.]+[.]){3,}[^/.]+|^https?://[^/]+/[^/]+/[^/]+"
# Official websites that are current, not deprecated, and belong to items with articles in at least three
# Wikimedia projects. Common categories are sampled by the last digit of the item number.
QUERY = f"""PREFIX p: <http://www.wikidata.org/prop/>
PREFIX ps: <http://www.wikidata.org/prop/statement/>
PREFIX pq: <http://www.wikidata.org/prop/qualifier/>
PREFIX wdt: <http://www.wikidata.org/prop/direct/>
PREFIX wikibase: <http://wikiba.se/ontology#>
SELECT DISTINCT ?item ?url ?s WHERE {{
  ?item p:P856 ?st . ?st ps:P856 ?url ; wikibase:rank ?rank . FILTER(?rank != wikibase:DeprecatedRank)
  MINUS {{ ?st pq:P582 ?end }} MINUS {{ ?item wdt:P576 ?gone }}
  ?item wikibase:sitelinks ?s . FILTER(?s >= 3)
  FILTER(REGEX(STR(?url), "{RARE}") || (REGEX(STR(?url), "{COMMON}") && REGEX(STR(?item), "[01]$")))
}}"""


def get(url, **kwargs):
    response = requests.get(url, headers=HEADERS | kwargs.pop("headers", {}), timeout=180, **kwargs)
    response.raise_for_status()
    return response


def save(folder, name, data, **metadata):
    (folder / name).write_bytes(data)
    metadata.update(file=name, sha256=sha256(data).hexdigest(), retrieved_at=datetime.now(timezone.utc).isoformat())
    (folder / f"{name}.meta.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    print(name, len(data))


def collect(parent):
    folder = parent / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    folder.mkdir(parents=True)
    for source, (repo, path, license_id) in GITHUB.items():
        commit = get(f"https://api.github.com/repos/{repo}/commits/HEAD").json()["sha"]
        url = f"https://raw.githubusercontent.com/{repo}/{commit}/{path}"
        save(folder, f"{source}{Path(path).suffix}", get(url).content, source=source, url=url, license=license_id)
    data = get(QLEVER, params={"query": QUERY}, headers={"Accept": "text/tab-separated-values"}).content
    save(folder, "wikidata.tsv", data, source="wikidata", url=QLEVER, query=QUERY, license="CC0-1.0")
    return folder


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=Path("datasets/raw/stage3"))
    print(collect(parser.parse_args().parent))
