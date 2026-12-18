#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Sync the CISA KEV catalog into mirror/vuln.db and print a delta report.

Cheap to run hourly: conditional GET, then a catalogVersion check, then an upsert
of changed rows only. Exit code 0 always; the report lists added/changed CVEs.

  python3 -I pipeline/sync_kev.py --db mirror/vuln.db --state mirror/state.json
  python3 -I pipeline/sync_kev.py --file known_exploited_vulnerabilities.json   # offline
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import content_hash, db, http_get, load_state, now_iso, sanitize, save_state  # noqa: E402

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
REQUIRED = ("cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded",
            "shortDescription", "requiredAction", "dueDate")
WATCH = ("due_date", "ransomware", "forensic_triage", "required_action")


def fetch(state: dict, file: str | None):
    if file:
        return json.loads(Path(file).read_text())
    headers = {}
    if state.get("kev_etag"):
        headers["If-None-Match"] = state["kev_etag"]
    if state.get("kev_last_modified"):
        headers["If-Modified-Since"] = state["kev_last_modified"]
    status, hdrs, body = http_get(KEV_URL, headers)
    if status == 304:
        return None
    state["kev_etag"] = hdrs.get("ETag") or hdrs.get("Etag")
    state["kev_last_modified"] = hdrs.get("Last-Modified")
    return json.loads(body)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default="mirror/vuln.db")
    ap.add_argument("--state", default="mirror/state.json")
    ap.add_argument("--file", help="read a local KEV JSON instead of downloading")
    a = ap.parse_args()

    state = load_state(a.state)
    data = fetch(state, a.file)
    if data is None:
        print(json.dumps({"feed": "kev", "result": "not-modified", "catalog_version": state.get("kev_catalog_version")}))
        save_state(a.state, state)
        return
    for k in ("catalogVersion", "dateReleased", "count", "vulnerabilities"):
        if k not in data:
            sys.exit(f"KEV payload missing top-level '{k}'; schema changed? Not updating.")
    if data["catalogVersion"] == state.get("kev_catalog_version") and not a.file:
        print(json.dumps({"feed": "kev", "result": "unchanged", "catalog_version": data["catalogVersion"]}))
        save_state(a.state, state)
        return

    con = db(a.db)
    at = now_iso()
    added, changed, bad = [], [], []
    seen = set()
    with con:
        for v in data["vulnerabilities"]:
            if any(k not in v for k in REQUIRED):
                bad.append(v.get("cveID", "?"))
                continue
            name, _ = sanitize(v["vulnerabilityName"], 200)
            action, _ = sanitize(v["requiredAction"], 300)
            row = {
                "cve_id": v["cveID"], "vendor": v["vendorProject"], "product": v["product"], "name": name,
                "date_added": v["dateAdded"], "due_date": v["dueDate"],
                "ransomware": v.get("knownRansomwareCampaignUse"), "forensic_triage": v.get("forensicTriage"),
                "required_action": action, "cwes_json": json.dumps(v.get("cwes") or []),
                "catalog_version": data["catalogVersion"],
            }
            row["content_hash"] = content_hash({k: row[k] for k in row if k != "catalog_version"})
            seen.add(row["cve_id"])
            old = con.execute("SELECT * FROM kev WHERE cve_id=?", (row["cve_id"],)).fetchone()
            if old is None:
                added.append(row["cve_id"])
                con.execute("INSERT INTO changes VALUES (?,?,?,?,?,?)", (at, "kev", row["cve_id"], "in_kev", None, "true"))
            elif old["content_hash"] != row["content_hash"]:
                diffs = {f: (old[f], row[f]) for f in WATCH if old[f] != row[f]}
                changed.append({"cve_id": row["cve_id"], **{f: n for f, (_, n) in diffs.items()}})
                for f, (o, n) in diffs.items():
                    con.execute("INSERT INTO changes VALUES (?,?,?,?,?,?)", (at, "kev", row["cve_id"], f, o, n))
            else:
                continue
            con.execute(
                "INSERT OR REPLACE INTO kev VALUES (:cve_id,:vendor,:product,:name,:date_added,:due_date,"
                ":ransomware,:forensic_triage,:required_action,:cwes_json,:catalog_version,:content_hash)", row)
        removed = [r[0] for r in con.execute("SELECT cve_id FROM kev") if r[0] not in seen]
        for cid in removed:  # KEV removals are rare and significant: log, do not silently delete
            con.execute("INSERT INTO changes VALUES (?,?,?,?,?,?)", (at, "kev", cid, "in_kev", "true", "removed"))
            con.execute("DELETE FROM kev WHERE cve_id=?", (cid,))

    state.update(kev_catalog_version=data["catalogVersion"], kev_synced_at=at)
    save_state(a.state, state)
    print(json.dumps({
        "feed": "kev", "result": "updated", "catalog_version": data["catalogVersion"],
        "count": data["count"], "added": added[:200], "added_total": len(added),
        "changed": changed[:200], "changed_total": len(changed), "removed": removed, "schema_violations": bad,
    }, indent=1))


if __name__ == "__main__":
    main()
