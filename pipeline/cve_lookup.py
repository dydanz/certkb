#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Build compact CVE records (templates/cve-compact.schema.json) from mirror/vuln.db.

This is the function a read-only `vuln-intel` MCP server would expose as
`cve_lookup(ids[])`. It joins NVD + KEV + EPSS, computes priority deterministically,
and marks stale data.

  python3 -I pipeline/cve_lookup.py CVE-2026-76504 CVE-2014-0160 [--internet-facing]
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import db, load_state, now_iso, priority  # noqa: E402

STALE_AFTER = {"kev": dt.timedelta(hours=2), "nvd": dt.timedelta(hours=4)}


def is_stale(state: dict) -> bool:
    now = dt.datetime.now(dt.timezone.utc)
    for feed, limit in STALE_AFTER.items():
        ts = state.get(f"{feed}_synced_at")
        if not ts or now - dt.datetime.fromisoformat(ts) > limit:
            return True
    return False


def compact(con, cve_id: str, state: dict, internet_facing: bool = False) -> dict:
    c = con.execute("SELECT * FROM cve WHERE cve_id=?", (cve_id,)).fetchone()
    k = con.execute("SELECT * FROM kev WHERE cve_id=?", (cve_id,)).fetchone()
    e = con.execute("SELECT * FROM epss WHERE cve_id=? ORDER BY date DESC LIMIT 1", (cve_id,)).fetchone()
    if c is None and k is None:
        return {"cve_id": cve_id, "as_of": now_iso(), "error": "not in local mirror; run sync_nvd.py --cve"}
    pr, sla = priority(
        in_kev=k is not None, forensic_triage=k["forensic_triage"] if k else None,
        ransomware=k["ransomware"] if k else None, internet_facing=internet_facing,
        ssvc_exploitation=c["ssvc_exploitation"] if c else None,
        cvss=c["cvss_score"] if c else None, epss_percentile=e["percentile"] if e else None)
    return {
        "cve_id": cve_id,
        "as_of": now_iso(),
        "stale": is_stale(state),
        "status": c["status"] if c else None,
        "published": c["published"] if c else None,
        "summary": {"text": c["summary"] if c else "", "trust": "untrusted",
                    "injection_suspect": bool(c["injection_suspect"]) if c else False},
        "cvss": ({"version": c["cvss_version"], "base_score": c["cvss_score"], "vector": c["cvss_vector"]}
                 if c and c["cvss_score"] is not None else None),
        "ssvc": ({"version": "2.0.3", "role": c["ssvc_role"], "exploitation": c["ssvc_exploitation"],
                  "automatable": c["ssvc_automatable"], "technical_impact": c["ssvc_technical_impact"],
                  "decision": None}  # needs local Mission & Well-being input; see docs/02
                 if c and c["ssvc_role"] else None),
        "kev": ({"in_kev": True, "date_added": k["date_added"], "due_date": k["due_date"],
                 "ransomware": k["ransomware"], "forensic_triage": k["forensic_triage"],
                 "catalog_version": k["catalog_version"]} if k else {"in_kev": False}),
        "epss": {"score": e["score"], "percentile": e["percentile"], "date": e["date"]} if e else None,
        "affected": json.loads(c["affected_json"]) if c else [],
        "cwe": json.loads(c["cwe_json"]) if c else json.loads(k["cwes_json"]),
        "priority": pr,
        "remediation_sla_days": sla,
        "refs": [f"https://nvd.nist.gov/vuln/detail/{cve_id}"] + (json.loads(c["refs_json"])[:4] if c else []),
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("ids", nargs="+")
    ap.add_argument("--db", default="mirror/vuln.db")
    ap.add_argument("--state", default="mirror/state.json")
    ap.add_argument("--internet-facing", action="store_true")
    a = ap.parse_args()
    con, state = db(a.db), load_state(a.state)
    print(json.dumps([compact(con, i.upper(), state, a.internet_facing) for i in a.ids[:50]], indent=1))


if __name__ == "__main__":
    main()
