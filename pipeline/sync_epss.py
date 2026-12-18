#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Load the daily FIRST EPSS scores (one ~3 MB gzip CSV) into mirror/vuln.db.

Keeps 30 days of history and logs big jumps (percentile change >= 0.10) to `changes`.

  python3 -I pipeline/sync_epss.py
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import gzip
import io
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import db, http_get, load_state, now_iso, save_state  # noqa: E402

URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
KEEP_DAYS = 30
JUMP = 0.10


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default="mirror/vuln.db")
    ap.add_argument("--state", default="mirror/state.json")
    a = ap.parse_args()
    state = load_state(a.state)
    _, _, body = http_get(URL, timeout=120)
    text = gzip.decompress(body).decode()
    header = text.splitlines()[0]  # "#model_version:v2026.06.15,score_date:2026-12-17T12:00:21Z"
    meta = dict(p.split(":", 1) for p in header.lstrip("#").split(","))
    day = meta["score_date"][:10]
    if state.get("epss_date") == day:
        print(json.dumps({"feed": "epss", "result": "unchanged", "date": day}))
        return
    rows = list(csv.DictReader(io.StringIO(text.split("\n", 1)[1])))
    con, at = db(a.db), now_iso()
    prev_day = state.get("epss_date")
    with con:
        con.executemany("INSERT OR REPLACE INTO epss VALUES (?,?,?,?)",
                        ((r["cve"], day, float(r["epss"]), float(r["percentile"])) for r in rows))
        jumps = 0
        if prev_day:
            for cve, old, new in con.execute(
                    "SELECT n.cve_id, o.percentile, n.percentile FROM epss n JOIN epss o "
                    "ON o.cve_id=n.cve_id AND o.date=? WHERE n.date=? AND n.percentile - o.percentile >= ?",
                    (prev_day, day, JUMP)).fetchall():
                con.execute("INSERT INTO changes VALUES (?,?,?,?,?,?)", (at, "epss", cve, "percentile", str(old), str(new)))
                jumps += 1
        cutoff = (dt.date.fromisoformat(day) - dt.timedelta(days=KEEP_DAYS)).isoformat()
        con.execute("DELETE FROM epss WHERE date < ?", (cutoff,))
    state.update(epss_date=day, epss_model=meta.get("model_version"), epss_synced_at=at)
    save_state(a.state, state)
    print(json.dumps({"feed": "epss", "result": "updated", "date": day, "model": meta.get("model_version"),
                      "rows": len(rows), "percentile_jumps": jumps}))


if __name__ == "__main__":
    main()
