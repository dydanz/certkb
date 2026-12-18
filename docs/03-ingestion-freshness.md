# 03 — Ingestion and Freshness Strategy

## Pipeline at a glance

```text
             ┌────────────── scheduled jobs (cron / CI) ───────────────┐
 upstream    │  fetch (delta) → validate (JSON Schema) → normalise →   │   stores
 ─────────   │  slim → hash → diff → write                            │   ──────
 NVD API  ───┤  every 2h   lastModStartDate window                    ├─► mirror/vuln.db  (L)
 CVE V5   ───┤  hourly     cvelistV5 delta zip / git pull              ├─► mirror/vuln.db  (L)
 KEV      ───┤  every 1h   catalogVersion + ETag check                 ├─► mirror/vuln.db  (L)
 EPSS     ───┤  daily      single CSV                                  ├─► mirror/vuln.db  (L)
 OSV      ───┤  on demand  API /querybatch per SBOM; nightly all.zip   ├─► mirror/osv.db   (L)
 STIG/CaC ───┤  weekly     version check → distil → re-chunk changed   ├─► corpus/ + index (R)
 ATT&CK   ───┤  weekly     release tag check                           ├─► corpus/ + index (R)
 OSCAL    ───┤  weekly     release tag check                           ├─► corpus/ + index (R)
             └──────────────────────────────────────────────────────────┘
                                   │
                         change report (Markdown) → human review → .claude/knowledge (S)
```

Static-tier files are **never** written by the pipeline directly. The pipeline opens a
pull request or change report, and a human merges it. That one step keeps upstream
content from turning into always-loaded "instructions".

## Per-source sync recipes

### CISA KEV (smallest, highest signal)

- `GET https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` (or the `cisagov/kev-data` git mirror).
- Send `If-None-Match` / `If-Modified-Since`, then compare `catalogVersion` with `state.json`. Do nothing if unchanged.
- Validate against `known_exploited_vulnerabilities_schema.json`. Upsert by `cveID`. Emit `added[]` and `changed[]` (watch `dueDate`, `knownRansomwareCampaignUse`, `forensicTriage`).
- Any `added` entry that matches an inventory asset triggers a P0/P1 alert.
- Reference implementation: [`pipeline/sync_kev.py`](../pipeline/sync_kev.py).

### NVD CVE API 2.0

- Incremental: `GET /rest/json/cves/2.0?lastModStartDate=…&lastModEndDate=…&startIndex=…`, with the window starting at the cursor in `state.json`.
- Long-standing documented limits (re-check on the NVD developer page): `resultsPerPage` ≤ 2000, date windows ≤ 120 days, about 5 requests per 30 s without an API key and 50 with one. Send the key in the `apiKey` header. Sleep between pages.
- Keep from each record: id, status, published/lastModified, English description (truncated), CVSS v4.0/v3.1 primary metric, the CISA entry of `ssvcV203[].ssvcData.options`, `affected[].affectedData[]` (Affected v1.0), CWE, `cisaExploitAdd`/`cisaActionDue`, and up to five references. Drop the full `configurations` tree unless you do CPE matching. It is the bulk of the payload.
- Advance the cursor only after a window commits successfully, so a crash re-reads but never skips.
- Reference implementation: [`pipeline/sync_nvd.py`](../pipeline/sync_nvd.py).

### CVE List V5 (CNA + CISA ADP / Vulnrichment)

- Initial: clone `CVEProject/cvelistV5` or download the baseline zip. Then use hourly delta zips or `git pull` plus `deltaLog.json`.
- Use it as the first-seen source: new CVEs and CISA ADP SSVC often appear here before NVD finishes analysis.
- Parse with the CVE Record Format **5.2.0** schema. Accept 5.0/5.1 records, since old records are not rewritten.

### EPSS

- Download one daily gzip CSV (about 3 MB, about 430k rows). The first line carries `model_version` and `score_date`.
- Store `(cve, score, percentile, date)`, keep 30 days of history for trend, and log percentile jumps ≥ 0.10 to `changes`.
- Reference implementation: [`pipeline/sync_epss.py`](../pipeline/sync_epss.py).

### OSV

- Do not mirror everything unless you work offline. Call `POST https://api.osv.dev/v1/querybatch` with the PURLs from your SBOM (CycloneDX / SPDX), then `GET /v1/vulns/{id}` for hits only.
- Offline or air-gapped: nightly `all.zip` per ecosystem you actually use from the public OSV bucket.
- Reference implementation: [`pipeline/osv_query.py`](../pipeline/osv_query.py).

### Hardening and framework corpora (R tier)

- Weekly: compare the upstream release tag or file hash (GitHub releases API, DISA bundle filename) with `state.json`.
- On change: run the distiller (doc 01) and compute `content_hash` per record. **Re-embed only changed records.** Tombstone removed IDs instead of deleting them, so old findings still resolve.
- Store the upstream version in every record's `source_version`. The agent cites it in reports.

## Keeping payloads and token budgets small

| Technique | Effect |
|---|---|
| **Slim at ingest**: keep about 15 fields of a CVE, not about 300 | Raw NVD record 5–50 KB → compact record under 1.5 KB |
| **Truncate untrusted prose**: description ≤ 400 chars, references ≤ 5 | Caps tokens *and* prompt-injection surface |
| **Tool returns, not documents**: MCP tools return compact JSON plus a `ref`; full detail only through `get_*` by ID | The agent pulls detail on demand |
| **Batch tools**: `cve_lookup(ids[])` returns a table | One call for 50 CVEs, not 50 calls |
| **Pre-computed fields**: `priority`, `remediation_sla_days`, `ssvc.decision` | The model applies no policy arithmetic, so no tokens are spent on it and no errors are introduced |
| **Content-hash diffing** | Re-index only changed chunks; the change report lists only deltas |
| **Field-level change log** (`changes` table: cve, field, old, new, at) | "What changed since yesterday" is one small query |
| **Pagination with server-side filters** (severity, KEV, asset) | The agent never pages through 438k CVEs |

## Freshness SLOs and monitoring

| Feed | Max staleness | Alert when |
|---|---|---|
| KEV | 2 h | `catalogVersion` unchanged for over 3 business days (possible fetch failure, not just a quiet week: check HTTP status) |
| NVD | 4 h | cursor lag over 6 h, or more than 3 consecutive HTTP 403/503 responses |
| CVE V5 | 2 h | delta fetch fails twice |
| EPSS | 36 h | file date older than 2 days |
| Hardening / ATT&CK / OSCAL | 14 days | release tag newer than `source_version` |

Every MCP response carries `as_of`. If a feed is past its SLO, the tool adds
`"stale": true` and the agent must say so in its answer.
