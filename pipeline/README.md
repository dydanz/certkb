# pipeline/

Reference sync scripts for the Tier L mirror (`mirror/vuln.db`, SQLite). Standard library only, Python 3.10+.
Run them with `python3 -I` from the repository root.

| Script | Feed | Suggested schedule | What it does |
|---|---|---|---|
| `sync_kev.py` | CISA KEV | hourly | Conditional GET → `catalogVersion` check → upsert changed rows; logs added/changed/removed |
| `sync_nvd.py` | NVD CVE API 2.0 | every 2 h | `lastMod` windows from a saved cursor; keeps about 15 fields incl. CVSS v4/3.1, SSVC 2.0.3 options, Affected v1.0 |
| `sync_epss.py` | FIRST EPSS | daily | Loads the daily CSV; keeps 30 days; logs percentile jumps |
| `osv_query.py` | OSV.dev | per SBOM / on demand | `querybatch` by PURL, details for hits only |
| `cve_lookup.py` | (local DB) | called by MCP tool | Compact joined record + deterministic priority + staleness flag |
| `common.py` | — | — | DB schema, state cursor, untrusted-text sanitiser, priority rules |

```bash
python3 -I pipeline/sync_kev.py
NVD_API_KEY=... python3 -I pipeline/sync_nvd.py --since 2026-12-01T00:00:00Z
python3 -I pipeline/sync_epss.py
python3 -I pipeline/cve_lookup.py CVE-2026-76504 --internet-facing
python3 -I pipeline/osv_query.py pkg:pypi/jinja2@2.11.2
```

Tested 2026-12-18 against the live feeds: KEV 1,853 rows; NVD 612 CVEs (3-hour window + 2 single lookups);
EPSS 429,432 rows; OSV 12 advisories for `jinja2@2.11.2`. A second KEV run returned HTTP 304 (not modified).

The MCP server is `certkb` (doc 07): `certkb ingest mirror <vuln.db>` loads this mirror. Not included here: CVE List V5 delta sync, CPE configuration matching, the SSVC decision
calculation (needs your Mission & Well-being input; use the CERT/CC `ssvc` library).
