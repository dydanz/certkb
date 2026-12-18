---
id: kb-index
type: policy
title: "Security knowledge index"
summary: "Table of contents for .claude/knowledge. Read this first, then only the files a task needs."
source: internal
source_version: "2026-12-18"
license: internal
retrieved_at: 2026-12-18
review_by: 2027-03-18
phases: [review]
---

Copy this folder to `.claude/knowledge/` in the agent's project. One line per file. Keep this index under 1k tokens.

| File | Use when |
|---|---|
| `policy/severity-and-sla.md` | Turning CVSS / SSVC / KEV / EPSS into a priority and due date |
| `vuln/nvd-api-cheatsheet.md` | Reading NVD API 2.0 fields (schema 2.2.4: CVSS v4, SSVC 2.0.3, Affected v1.0) |
| `vuln/kev-fields.md` | Interpreting KEV entries, including `forensicTriage` under BOD 26-04 |
| `hardening/index.md` | Choosing a baseline and finding rules (rules themselves are in the search index, not here) |

Live data (never in this folder): `mcp__vuln-intel__cve_lookup`, `kev_status`, `epss`, `osv_query`, `changes_since`.
Large corpora (search, do not load): `mcp__kb-search__search`, `get_by_id`.
