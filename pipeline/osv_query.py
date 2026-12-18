#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Match package URLs (PURLs) against OSV.dev with one batch call, then fetch details for hits only.

  python3 -I pipeline/osv_query.py pkg:pypi/jinja2@2.11.2 pkg:npm/lodash@4.17.15
  python3 -I pipeline/osv_query.py --sbom bom.cdx.json          # CycloneDX components[].purl

Output: compact rows (id, aliases incl. CVE, summary (untrusted, capped), fixed versions).
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import UA, http_get, sanitize  # noqa: E402

API = "https://api.osv.dev/v1"


def post(path: str, payload: dict) -> dict:
    req = urllib.request.Request(f"{API}{path}", data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json", "User-Agent": UA})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read())


def purls_from_sbom(path: str) -> list:
    doc = json.loads(Path(path).read_text())
    return sorted({c["purl"] for c in doc.get("components", []) if c.get("purl")})


def fixed_versions(vuln: dict) -> list:
    out = set()
    for aff in vuln.get("affected", []):
        for rng in aff.get("ranges", []):
            for ev in rng.get("events", []):
                if "fixed" in ev:
                    out.add(ev["fixed"])
    return sorted(out)[:10]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("purls", nargs="*")
    ap.add_argument("--sbom")
    a = ap.parse_args()
    purls = a.purls + (purls_from_sbom(a.sbom) if a.sbom else [])
    if not purls:
        sys.exit("give PURLs or --sbom")

    results = []
    for i in range(0, len(purls), 1000):  # querybatch accepts many queries per call
        chunk = purls[i:i + 1000]
        res = post("/querybatch", {"queries": [{"package": {"purl": p}} for p in chunk]})
        for purl, r in zip(chunk, res.get("results", [])):
            for v in r.get("vulns", []):
                _, _, body = http_get(f"{API}/vulns/{v['id']}")
                full = json.loads(body)
                text, suspect = sanitize(full.get("summary") or full.get("details"), 300)
                results.append({
                    "purl": purl, "id": full["id"],
                    "aliases": [x for x in full.get("aliases", []) if x.startswith(("CVE-", "GHSA-"))],
                    "summary": {"text": text, "trust": "untrusted", "injection_suspect": suspect},
                    "fixed": fixed_versions(full), "modified": full.get("modified"),
                    "severity": [s.get("score") for s in full.get("severity", [])][:2],
                })
    print(json.dumps({"queried": len(purls), "hits": len(results), "results": results}, indent=1))


if __name__ == "__main__":
    main()
