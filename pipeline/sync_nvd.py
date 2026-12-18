#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Incremental NVD CVE API 2.0 sync into mirror/vuln.db (slim records only).

Reads metrics.cvssMetricV40/V31/V30, metrics.ssvcV203 (SSVC 2.0.3) and
cve.affected[].affectedData (CVE Affected v1.0), which NVD added in 2026.

  NVD_API_KEY=... python3 -I pipeline/sync_nvd.py --since 2026-12-16T00:00:00Z
  python3 -I pipeline/sync_nvd.py --cve CVE-2026-76504        # single record
  python3 -I pipeline/sync_nvd.py                              # resume from state cursor

Paging/limits follow NVD's documented rules (resultsPerPage <= 2000, date windows
<= 120 days, about 5 req/30 s keyless, 50 with key). Re-check them on the NVD
developer page before raising concurrency.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
import time
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import content_hash, db, http_get, load_state, now_iso, sanitize, save_state  # noqa: E402

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE = 2000
MAX_WINDOW = dt.timedelta(days=120)
TRACKED = ("cvss_score", "ssvc_exploitation", "ssvc_automatable", "ssvc_technical_impact", "status")


def pick_cvss(metrics: dict):
    for key, ver in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        items = metrics.get(key) or []
        if not items:
            continue
        best = next((m for m in items if m.get("type") == "Primary"), items[0])
        d = best.get("cvssData", {})
        return ver, d.get("baseScore"), d.get("vectorString")
    return None, None, None


def pick_ssvc(metrics: dict) -> dict:
    """metrics.ssvcV203[].ssvcData.options is a list of one-key dicts."""
    out = {}
    for entry in metrics.get("ssvcV203") or []:
        data = entry.get("ssvcData") or entry  # tolerate both observed and schema shapes
        opts = {}
        for o in data.get("options") or []:
            if isinstance(o, dict):
                opts.update({k.lower(): str(v).lower() for k, v in o.items()})
        out = {
            "role": data.get("role"),
            "timestamp": data.get("timestamp"),
            "exploitation": opts.get("exploitation"),
            "automatable": opts.get("automatable"),
            "technical_impact": opts.get("technicalimpact") or opts.get("technical impact"),
        }
        if out["role"] and "cisa" in out["role"].lower():
            break  # prefer the CISA ADP assessment when several exist
    return out


def slim_affected(cve: dict, limit: int = 10) -> list:
    rows = []
    for block in cve.get("affected") or []:
        for a in block.get("affectedData") or ([block] if "product" in block else []):
            rows.append({
                "vendor": a.get("vendor"), "product": a.get("product") or a.get("packageName"),
                "purl": a.get("packageURL"), "cpe": (a.get("cpes") or [])[:5],
                "default_status": a.get("defaultStatus"),
                "versions": [{k: v[k] for k in ("version", "lessThan", "lessThanOrEqual", "versionType", "status") if k in v}
                             for v in (a.get("versions") or [])[:10]],
            })
            if len(rows) >= limit:
                return rows
    return rows


def slim(cve: dict) -> dict:
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    text, suspect = sanitize(desc, 400)
    ver, score, vector = pick_cvss(cve.get("metrics") or {})
    ssvc = pick_ssvc(cve.get("metrics") or {})
    cwes = sorted({d["value"] for w in cve.get("weaknesses", []) for d in w.get("description", [])
                   if d.get("value", "").startswith("CWE-")})
    row = {
        "cve_id": cve["id"], "status": cve.get("vulnStatus"), "published": cve.get("published"),
        "last_modified": cve.get("lastModified"), "summary": text, "injection_suspect": int(suspect),
        "cvss_version": ver, "cvss_score": score, "cvss_vector": vector,
        "ssvc_role": ssvc.get("role"), "ssvc_exploitation": ssvc.get("exploitation"),
        "ssvc_automatable": ssvc.get("automatable"), "ssvc_technical_impact": ssvc.get("technical_impact"),
        "ssvc_timestamp": ssvc.get("timestamp"),
        "affected_json": json.dumps(slim_affected(cve)), "cwe_json": json.dumps(cwes),
        "refs_json": json.dumps([r["url"] for r in cve.get("references", [])[:5]]),
    }
    row["content_hash"] = content_hash({k: v for k, v in row.items() if k != "last_modified"})
    return row


def upsert(con, rows: list, at: str) -> tuple[int, int]:
    new = changed = 0
    for r in rows:
        old = con.execute("SELECT * FROM cve WHERE cve_id=?", (r["cve_id"],)).fetchone()
        if old is None:
            new += 1
        elif old["content_hash"] == r["content_hash"]:
            continue
        else:
            changed += 1
            for f in TRACKED:
                if old[f] != r[f]:
                    con.execute("INSERT INTO changes VALUES (?,?,?,?,?,?)", (at, "nvd", r["cve_id"], f, str(old[f]), str(r[f])))
        cols = ",".join(r)
        con.execute(f"INSERT OR REPLACE INTO cve ({cols}) VALUES ({','.join('?' * len(r))})", tuple(r.values()))
    return new, changed


def fetch_window(start: dt.datetime, end: dt.datetime, key: str | None):
    idx = 0
    while True:
        q = {"lastModStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
             "lastModEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
             "resultsPerPage": PAGE, "startIndex": idx}
        _, _, body = http_get(f"{API}?{urllib.parse.urlencode(q)}", {"apiKey": key} if key else None, timeout=120)
        page = json.loads(body)
        yield [v["cve"] for v in page.get("vulnerabilities", [])]
        idx += page.get("resultsPerPage", 0)
        if idx >= page.get("totalResults", 0) or page.get("resultsPerPage", 0) == 0:
            return
        time.sleep(0.7 if key else 6.5)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default="mirror/vuln.db")
    ap.add_argument("--state", default="mirror/state.json")
    ap.add_argument("--since", help="ISO time; default: state cursor, else 24 h ago")
    ap.add_argument("--cve", help="sync one CVE id only")
    a = ap.parse_args()
    key = os.environ.get("NVD_API_KEY")
    con, state, at = db(a.db), load_state(a.state), now_iso()

    if a.cve:
        _, _, body = http_get(f"{API}?cveId={urllib.parse.quote(a.cve)}", {"apiKey": key} if key else None)
        rows = [slim(v["cve"]) for v in json.loads(body).get("vulnerabilities", [])]
        with con:
            n, c = upsert(con, rows, at)
        print(json.dumps({"feed": "nvd", "cve": a.cve, "new": n, "changed": c}))
        return

    since = a.since or state.get("nvd_cursor")
    start = (dt.datetime.fromisoformat(since.replace("Z", "+00:00")) if since
             else dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1))
    end_all = dt.datetime.now(dt.timezone.utc)
    total_new = total_changed = 0
    while start < end_all:
        end = min(start + MAX_WINDOW, end_all)
        for cves in fetch_window(start, end, key):
            with con:  # commit per page
                n, c = upsert(con, [slim(x) for x in cves], at)
            total_new, total_changed = total_new + n, total_changed + c
        state["nvd_cursor"] = end.isoformat()  # advance only after the window committed
        save_state(a.state, state)
        start = end
    state["nvd_synced_at"] = at
    save_state(a.state, state)
    print(json.dumps({"feed": "nvd", "result": "ok", "cursor": state["nvd_cursor"],
                      "new": total_new, "changed": total_changed}))


if __name__ == "__main__":
    main()
