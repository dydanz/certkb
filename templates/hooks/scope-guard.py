#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""PreToolUse hook: deny tool calls that name targets outside the active engagement scope.

Claude Code passes the pending tool call as JSON on stdin. Exit 0 allows the call
(normal permission rules still apply). Exit 2 blocks it, and stderr is shown to the model.

Fails closed: missing scope, changed scope hash, unparseable input, or an
out-of-window call all block.

Active engagement: $SEC_ENGAGEMENT or the first line of .claude/active-engagement.
Requires PyYAML for scope.yaml (pip install pyyaml); without it the hook blocks.
"""
import datetime as dt
import hashlib
import ipaddress
import json
import os
import re
import socket
import sys
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(os.environ.get("CLAUDE_PROJECT_DIR", ".")).resolve()

HOST_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b", re.I)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")
URL_RE = re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s'\"<>]+", re.I)
# Strings that look like hostnames but are files or flags.
NOT_HOST_SUFFIX = (".py", ".sh", ".json", ".yaml", ".yml", ".txt", ".md", ".log", ".xml", ".csv", ".conf")


def block(msg: str) -> None:
    print(f"scope-guard: BLOCKED: {msg}", file=sys.stderr)
    sys.exit(2)


def load_scope():
    eng = os.environ.get("SEC_ENGAGEMENT")
    marker = ROOT / ".claude" / "active-engagement"
    if not eng and marker.exists():
        eng = marker.read_text().splitlines()[0].strip()
    if not eng:
        block("no active engagement (set SEC_ENGAGEMENT or .claude/active-engagement)")
    path = ROOT / "engagements" / eng / "scope.yaml"
    if not path.exists():
        block(f"scope file missing: {path}")
    raw = path.read_bytes()
    lock = path.with_suffix(".sha256")
    if not lock.exists() or lock.read_text().split()[0] != hashlib.sha256(raw).hexdigest():
        block("scope.yaml hash does not match scope.sha256 recorded at kickoff")
    try:
        import yaml  # type: ignore
    except ImportError:
        block("PyYAML not installed; cannot read scope")
    return yaml.safe_load(raw)


def in_window(scope) -> bool:
    w = scope.get("window") or {}
    now = dt.datetime.now(dt.timezone.utc)
    start = dt.datetime.fromisoformat(str(w["start"]))
    end = dt.datetime.fromisoformat(str(w["end"]))
    return start <= now <= end


def extract_targets(tool_input: dict) -> set:
    text = " ".join(str(v) for v in tool_input.values() if isinstance(v, (str, int)))
    found = set()
    for u in URL_RE.findall(text):
        host = urlsplit(u).hostname
        if host:
            found.add(host.lower())
        text = text.replace(u, " ")
    found.update(IPV4_RE.findall(text))
    for tok in re.split(r"[\s'\"<>,;()=]+", text):  # IPv6 literals, with or without brackets/prefix
        tok = tok.strip("[]")
        if tok.count(":") >= 2:
            try:
                found.add(str(ipaddress.ip_network(tok.split("]")[0], strict=False)))
            except ValueError:
                pass
    for h in HOST_RE.findall(text):
        if not h.lower().endswith(NOT_HOST_SUFFIX):
            found.add(h.lower())
    return found


def resolve(target: str) -> list:
    try:
        return [ipaddress.ip_network(target, strict=False)]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(target, None)
    except socket.gaierror:
        return []
    return sorted({ipaddress.ip_network(i[4][0]) for i in infos}, key=str)


def allowed(target: str, scope) -> tuple:
    t = scope.get("targets") or {}
    x = scope.get("exclusions") or {}
    in_cidrs = [ipaddress.ip_network(c, strict=False) for c in t.get("cidrs", [])]
    ex_cidrs = [ipaddress.ip_network(c, strict=False) for c in x.get("cidrs", [])]
    url_hosts = {urlsplit(u).hostname for u in t.get("urls", [])}
    hosts = {h.lower() for h in t.get("hostnames", [])} | {h for h in url_hosts if h}
    ex_hosts = {h.lower() for h in x.get("hostnames", [])}

    if target in ex_hosts:
        return False, "explicitly excluded hostname"
    nets = resolve(target)
    if not nets:
        return False, "does not resolve; cannot verify scope"
    for n in nets:  # re-resolved at call time (DNS can change mid-engagement)
        if any(n.subnet_of(e) for e in ex_cidrs if n.version == e.version):
            return False, f"resolves to excluded range ({n})"
    if target in hosts:
        return True, "listed hostname"
    if all(any(n.subnet_of(c) for c in in_cidrs if n.version == c.version) for n in nets):
        return True, "inside authorised CIDR"
    return False, "not listed in scope targets"


def main() -> None:
    try:
        call = json.load(sys.stdin)
    except Exception:
        block("unparseable hook input")
    tool_input = call.get("tool_input") or {}
    targets = extract_targets(tool_input)
    if not targets:
        sys.exit(0)  # nothing network-facing named; normal permission rules apply
    scope = load_scope()
    if not in_window(scope):
        block("outside the authorised test window")
    for tgt in sorted(targets):
        ok, why = allowed(tgt, scope)
        if not ok:
            block(f"target '{tgt}' {why}. Ask the human to update scope; do not retry with variants.")
    sys.exit(0)


if __name__ == "__main__":
    main()
