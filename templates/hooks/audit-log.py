#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""PostToolUse hook: append one JSON line per tool call to an append-only audit log.

Stores hashes of input and output, not the content, so secrets and customer data
do not end up in the log. Point AUDIT_LOG at storage the agent cannot write to
directly (for example a file with chattr +a, or a log shipper socket).
"""
import datetime as dt
import hashlib
import json
import os
import sys

LOG = os.environ.get("AUDIT_LOG", os.path.join(os.environ.get("CLAUDE_PROJECT_DIR", "."), ".audit", "tool-calls.jsonl"))


def h(obj) -> str:
    return "sha256:" + hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()


def main() -> None:
    try:
        call = json.load(sys.stdin)
    except Exception:
        call = {}
    rec = {
        "ts": dt.datetime.now(dt.timezone.utc).isoformat(),
        "session": call.get("session_id"),
        "engagement": os.environ.get("SEC_ENGAGEMENT"),
        "tool": call.get("tool_name"),
        "input_hash": h(call.get("tool_input")),
        "output_hash": h(call.get("tool_response")),
    }
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")


if __name__ == "__main__":
    main()
