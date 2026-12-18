# SPDX-License-Identifier: AGPL-3.0-or-later
"""Shared helpers for the sync scripts: SQLite store, state cursors, sanitising, priority.

Standard library only. Python 3.10+.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import sqlite3
import time
import unicodedata
import urllib.error
import urllib.request
from pathlib import Path

UA = "sec-agent-kb-sync/0.1"

SCHEMA = """
CREATE TABLE IF NOT EXISTS cve (
  cve_id TEXT PRIMARY KEY, status TEXT, published TEXT, last_modified TEXT,
  summary TEXT, injection_suspect INTEGER DEFAULT 0,
  cvss_version TEXT, cvss_score REAL, cvss_vector TEXT,
  ssvc_role TEXT, ssvc_exploitation TEXT, ssvc_automatable TEXT, ssvc_technical_impact TEXT, ssvc_timestamp TEXT,
  affected_json TEXT, cwe_json TEXT, refs_json TEXT, content_hash TEXT
);
CREATE TABLE IF NOT EXISTS kev (
  cve_id TEXT PRIMARY KEY, vendor TEXT, product TEXT, name TEXT,
  date_added TEXT, due_date TEXT, ransomware TEXT, forensic_triage TEXT,
  required_action TEXT, cwes_json TEXT, catalog_version TEXT, content_hash TEXT
);
CREATE TABLE IF NOT EXISTS epss (cve_id TEXT, date TEXT, score REAL, percentile REAL, PRIMARY KEY (cve_id, date));
CREATE TABLE IF NOT EXISTS changes (
  at TEXT, feed TEXT, cve_id TEXT, field TEXT, old TEXT, new TEXT
);
CREATE INDEX IF NOT EXISTS changes_at ON changes(at);
"""


def db(path: str | Path) -> sqlite3.Connection:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    con.row_factory = sqlite3.Row
    con.executescript(SCHEMA)
    return con


def load_state(path: str | Path) -> dict:
    p = Path(path)
    return json.loads(p.read_text()) if p.exists() else {}


def save_state(path: str | Path, state: dict) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=1, sort_keys=True))
    tmp.replace(p)  # atomic: a crash never leaves a half-written cursor


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def http_get(url: str, headers: dict | None = None, timeout: int = 60, retries: int = 4):
    """GET with backoff. Returns (status, headers, body_bytes). 304 returns body b''."""
    h = {"User-Agent": UA, **(headers or {})}
    delay = 6.0
    for attempt in range(retries):
        req = urllib.request.Request(url, headers=h)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status, dict(r.headers), r.read()
        except urllib.error.HTTPError as e:
            if e.code == 304:
                return 304, dict(e.headers), b""
            if e.code in (403, 429, 500, 502, 503, 504) and attempt < retries - 1:
                time.sleep(delay)
                delay *= 2
                continue
            raise
        except urllib.error.URLError:
            if attempt < retries - 1:
                time.sleep(delay)
                delay *= 2
                continue
            raise
    raise RuntimeError("unreachable")


def content_hash(obj) -> str:
    return "sha256:" + hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


# --- untrusted text handling (doc 04, A2-A4) --------------------------------

_CTRL = re.compile(r"[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")
_MD_LINK = re.compile(r"!?\[([^\]]*)\]\([^)]*\)")
_B64 = re.compile(r"[A-Za-z0-9+/=]{200,}")
_INJECT = re.compile(
    r"(ignore (all|any|the)? ?(previous|prior|above)|disregard (the|all|previous)|you are (now )?(an? )?(ai|assistant|claude)"
    r"|system prompt|as an ai|assistant[:,]|run the following|execute (this|the following)|<\s*/?\s*(system|instructions?)\s*>)",
    re.I,
)


def sanitize(text: str | None, limit: int = 400) -> tuple[str, bool]:
    """Normalise, strip control/bidi chars and links, cap length, flag likely injection."""
    if not text:
        return "", False
    t = unicodedata.normalize("NFKC", text)
    t = _CTRL.sub("", t)
    t = _MD_LINK.sub(r"\1", t)
    t = _B64.sub("[base64 removed]", t)
    t = " ".join(t.split())
    suspect = bool(_INJECT.search(t))
    if len(t) > limit:
        t = t[: limit - 1].rstrip() + "…"
    return t, suspect


# --- priority (doc 02); deterministic, tune numbers to local policy ----------

def priority(*, in_kev: bool, forensic_triage: str | None = None, ransomware: str | None = None,
             internet_facing: bool = False, ssvc_decision: str | None = None,
             ssvc_exploitation: str | None = None, cvss: float | None = None,
             epss_percentile: float | None = None) -> tuple[str, int]:
    """Return (priority, sla_days). First matching rule wins."""
    if in_kev and internet_facing and (forensic_triage == "Yes" or ransomware == "Known"):
        return "P0", 7
    if in_kev or ssvc_decision == "Act" or ssvc_exploitation == "active":
        return "P1", 14
    if ssvc_decision == "Attend" or (cvss or 0) >= 9.0 or (epss_percentile or 0) >= 0.95:
        return "P2", 30
    if (cvss or 0) >= 7.0 or ssvc_decision == "Track*" or ssvc_exploitation == "public_poc":
        return "P3", 90
    return "P4", 180
