# Security Knowledge Base Blueprint + CERT Knowledge MCP Server

Architecture and source blueprint for a cybersecurity knowledge base that backs a
Claude-based **defensive** security assistant. It is meant for `.claude/knowledge`,
RAG indexing and MCP-connected tools.

**`certkb`** ([doc 07](docs/07-cert-kb-mcp-server.md)) serves that knowledge base to Claude Code over MCP. It is one Go binary for a single engineer up to a team of about 30. An agent sends its task intent and stack, and gets back short, cited cards within a token budget. It fetches full text only for the cards it uses.

Goal: the agent works from current, authoritative data. It should not recall controls
from memory, and it should spend few context tokens doing it.

## Deliverables

| # | Deliverable | File |
|---|---|---|
| 1 | Source matrix: sources by domain, cadence, format and integration tier | [docs/01-source-matrix.md](docs/01-source-matrix.md) |
| 2 | Directory layout and frontmatter/JSON schemas | [docs/02-directory-and-schema.md](docs/02-directory-and-schema.md) |
| 3 | Ingestion and freshness pipeline | [docs/03-ingestion-freshness.md](docs/03-ingestion-freshness.md) |
| 4 | Security and guardrail checklist | [docs/04-guardrails-checklist.md](docs/04-guardrails-checklist.md) |
| — | Pentest and threat-modeling workflow (domain 3) | [docs/05-assessment-methodology.md](docs/05-assessment-methodology.md) |
| — | Context and memory architecture (domain 4) | [docs/06-context-memory.md](docs/06-context-memory.md) |
| 5 | CERT Knowledge MCP Server: architecture and DB decision, data model and chunking, MCP tool spec, Go layout, ingestion workflow | [docs/07-cert-kb-mcp-server.md](docs/07-cert-kb-mcp-server.md) |

## Getting started (`certkb`)

The database starts **empty**: the repo and the Docker image hold only the code and the curated Markdown in `knowledge/`. You fill it once with `certkb seed`, and re-run the same command to update. Pick one of three ways to run it.

| Option | Best for | Database | Needs |
|---|---|---|---|
| A. Local binary | One engineer, Claude Code on the same machine | SQLite file | Go 1.26 |
| B. Docker | Trying it without installing Go | SQLite in a Docker volume | Docker |
| C. Docker Compose | A team server | PostgreSQL 17 + pgvector | Docker with Compose |

### A. Local binary

**1. Build**

```bash
git clone https://github.com/dydanz/certkb.git && cd certkb
go build -o certkb ./cmd/certkb
```

**2. Initialize the database**

```bash
export CERTKB_DSN=sqlite:$PWD/certkb.db
./certkb seed --osv Go
```

`seed` creates the schema, loads the curated knowledge from `knowledge/`, then downloads and loads the advisories for one OSV ecosystem. To add more ecosystems, run it again with another name. Use the exact OSV spelling: `PyPI`, `npm`, `Maven`, `crates.io`, `RubyGems`, `NuGet`, `Packagist`, `Debian`, `Alpine` and so on.

```bash
./certkb seed --osv PyPI
./certkb seed --osv npm
```

**3. Check it**

```bash
./certkb stats
./certkb search "ssh brute force evidence" --os linux --phase triage
./certkb lookup --ecosystem go --package golang.org/x/net --version v0.17.0
```

**4. Connect Claude Code** (stdio; every served chunk is written to the audit log)

```bash
claude mcp add cert-kb -e CERTKB_DSN=sqlite:$PWD/certkb.db -- $PWD/certkb serve --transport stdio --audit $PWD/audit.jsonl
```

**Optional: NVD scores, CISA KEV and EPSS.** OSV alone gives package ranges and a qualitative severity. For CVSS, EPSS and the KEV "exploited in the wild" flag, build the mirror with the Python scripts (standard library only), then seed with it:

```bash
python3 -I pipeline/sync_kev.py
python3 -I pipeline/sync_epss.py
python3 -I pipeline/sync_nvd.py --since 2026-12-01T00:00:00Z   # set NVD_API_KEY for higher rate limits
./certkb seed --osv Go --mirror mirror/vuln.db
```

**Keep it current.** Run the same `seed` commands on a schedule (for example, daily). Unchanged records are skipped, so re-runs are quick.

### B. Docker

```bash
docker build -f deploy/Dockerfile -t certkb .
docker run --rm -v certkb-data:/data -e CERTKB_DSN=sqlite:/data/kb.db certkb seed --osv Go
docker run --rm -v certkb-data:/data -e CERTKB_DSN=sqlite:/data/kb.db certkb stats
```

To serve it over HTTP, create an access token. `certkb token new` prints the token once (give it to the user) and a hashed entry: put that entry in a JSON list in `tokens.json`.

```bash
docker run --rm certkb token new --name alice --max-tlp amber
echo '[ <paste the printed entry here> ]' > tokens.json
docker run -d --name certkb -p 127.0.0.1:8080:8080 --read-only \
  -v certkb-data:/data:ro -v certkb-audit:/var/log/certkb \
  -v "$PWD/tokens.json":/run/secrets/certkb_tokens:ro \
  -e CERTKB_DSN=sqlite:/data/kb.db certkb
curl -s 127.0.0.1:8080/readyz
```

Clients connect to `http://127.0.0.1:8080/mcp` with `Authorization: Bearer <token>`. Put a TLS reverse proxy in front before exposing it beyond localhost. To use the NVD/KEV/EPSS mirror, mount it read-only and add `--mirror`: `-v "$PWD/mirror":/in:ro ... seed --osv Go --mirror /in/vuln.db`.

### C. Docker Compose (team server, PostgreSQL)

The server connects with a SELECT-only database role; loading data uses a separate admin role.

```bash
mkdir -p deploy/secrets
export CERTKB_ADMIN_PW=$(openssl rand -hex 16) CERTKB_READER_PW=$(openssl rand -hex 16)
printf %s "$CERTKB_ADMIN_PW" > deploy/secrets/pg_admin_password
# deploy/secrets/tokens.json: a JSON list of entries from `certkb token new` (see B)

docker compose -f deploy/compose.yaml up -d db
docker compose -f deploy/compose.yaml run --rm admin seed --osv Go
docker compose -f deploy/compose.yaml exec -T db psql -U certkb_admin -d certkb \
  -v reader_password="$CERTKB_READER_PW" < deploy/reader-role.sql
docker compose -f deploy/compose.yaml up -d certkb
curl -s 127.0.0.1:8080/readyz
```

Keep the two passwords: compose needs them in the environment on every run. `deploy/secrets/` is git-ignored. To update the data, re-run the `admin seed` line.

### Command reference

`./certkb` with no arguments lists every command. The ones you need most often:

| Command | Purpose |
|---|---|
| `seed [--osv <Ecosystem>] [--mirror vuln.db]` | Create or update the database (idempotent) |
| `ingest md <dir>` | Load your own curated Markdown (see `templates/` for frontmatter) |
| `stats`, `stale` | Counts, last ingest, and docs past their review date |
| `search`, `lookup`, `pack` | The same queries the MCP tools run |
| `token new` | Issue an HTTP access token |
| `audit-verify <file>` | Check the audit log hash chain |

Templates and reference code:

- [`templates/`](templates/): frontmatter templates, JSON Schemas, engagement scope file, Claude Code permission and hook examples.
- [`pipeline/`](pipeline/): small, standard-library-only sync scripts for KEV, NVD and OSV.
- [`knowledge/`](knowledge/): curated knowledge, served by `certkb`: Linux forensics and containment playbooks, Go service triage, VA recon and TLS checks, Linux hardening, Go secure-coding rules, auth baseline, plus the original worked examples.
- [`cmd/certkb`](cmd/certkb/), [`internal/`](internal/): the Go MCP server, store, retrieval, ingesters and audit log.
- [`deploy/`](deploy/): Dockerfile, compose file (PostgreSQL 17 + pgvector), SELECT-only role SQL.

## Design principles

1. **Three tiers, never mixed.**
   - **Static:** slow-changing, curated, always loaded or loaded by a skill.
   - **Retrieved:** large corpora, chunked and indexed.
   - **Live:** fast-changing facts, fetched per question through read-only MCP tools.

   CVE facts are never stored in static Markdown.
2. **Structured over prose.** Each rule or advisory is one small record with typed metadata. PDFs are distilled once, offline, never at query time.
3. **Provenance on every record:** `source`, `source_version`, `retrieved_at` and `content_hash`. The agent cites them, and stale records can be found.
4. **Untrusted by default.** CVE descriptions, scanner output, logs and web pages are data. They are fenced, size-capped and never treated as instructions. See [doc 04](docs/04-guardrails-checklist.md).
5. **Read-only first.** Anything that touches a target system needs an engagement scope file and a human approval.

## Verified facts (checked 2026-12-18 against primary sources)

The brief named the June 2026 NVD schema additions. They are confirmed, plus several other current versions:

| Item | Current state | Primary source |
|---|---|---|
| NVD CVE API | JSON schema titled **"NVD Vulnerability Data API version 2.2.4"**. `cve.metrics` now includes `ssvcV203[]` next to `cvssMetricV40/V31/V30/V2`; `cve.affected[]` added | `https://csrc.nist.gov/schema/nvd/api/2.0/cve_api_json_2.0.schema` |
| NVD SSVC v2.0.3 object | Schema defines `computed`, `options[]`, `timestamp`, `role`, `version`, `decisionTree{id, decisionTreeUrl}`, `generator`. **Live records** (checked on CVE-2026-76504) carry `metrics.ssvcV203[].{source, ssvcData{id, timestamp, role: "CISA Coordinator", version: "2.0.3", options: [{exploitation}, {automatable}, {technicalImpact}]}}`, with no `computed` and no final decision | `https://csrc.nist.gov/schema/nvd/api/2.0/ssvc-v2.0.3.json` + live API |
| NVD CVE Affected v1.0 | Live records wrap entries as `cve.affected[].{source, affectedData[]}`. Entry fields: `vendor`, `product`, `packageName`, `packageURL`, `collectionURL`, `repo`, `cpes[]`, `modules[]`, `programFiles[]`, `programRoutines[]`, `platforms[]`, `defaultStatus`, `versions[]{version,status,versionType,lessThan,lessThanOrEqual,changes[]}`; status ∈ affected/unaffected/unknown | `https://csrc.nist.gov/schema/nvd/api/2.0/cve_affected_1.0.json` |
| CVE Record Format | **5.2.0** (released 2025-10-29); adds PURL in `affected` | github.com/CVEProject/cve-schema releases |
| FIRST EPSS | Daily gzip CSV, model `v2026.06.15`; 429,432 scored CVEs on 2026-12-17 | `epss.empiricalsecurity.com` (old `epss.cyentia.com` redirects there) |
| CISA KEV | Catalog `2026.12.17`, 1,853 entries (152 with `forensicTriage: Yes`). Schema now has **`forensicTriage`** (Yes/No, per **BOD 26-04**, which replaced BOD 22-01) and `cwes[]` | github.com/cisagov/kev-data |
| OSV schema | **1.9.3** (2026-11-30) | github.com/ossf/osv-schema releases |
| SSVC (CERT/CC) | **2026.10.0** (decision tables and Python lib) | github.com/CERTCC/SSVC |
| MITRE ATT&CK (STIX) | **v20.1** (2026-11-05) | github.com/mitre-attack/attack-stix-data |
| OWASP ASVS | **5.0.0** | github.com/OWASP/ASVS |
| OWASP WSTG | Last tagged stable is **v4.2**; the `latest` web edition is maintained continuously | github.com/OWASP/wstg |
| NIST OSCAL | Model **1.2.3**; `oscal-content` **v1.6.0** (SP 800-53 Rev 5 catalog and baselines) | github.com/usnistgov/OSCAL, usnistgov/oscal-content |
| ComplianceAsCode | **v0.1.83** (XCCDF/OVAL, Ansible, Kubernetes remediations) | github.com/ComplianceAsCode/content |
| MCP specification | **2026-07-28** | github.com/modelcontextprotocol/modelcontextprotocol |

Not verified: the NVD rate limits and paging rules cited in doc 03 come from the long-standing
API documentation. The NVD developer page was behind a Cloudflare challenge during this check.
Confirm them before tuning the pipeline.

## License

- **Code** (`cmd/`, `internal/`, `pipeline/`, hooks, `deploy/`): [GNU AGPL-3.0-or-later](LICENSE). If you modify certkb and run it as a network service, you must offer your users the modified source (AGPL section 13).
- **Docs and knowledge content** (`docs/`, `knowledge/`, templates): [CC-BY-4.0](LICENSE-docs).
- **No warranty, no liability**: everything is provided "AS IS". Use it only for authorized, defensive work; see [SECURITY.md](SECURITY.md).
- **Third-party data**: OSV, NVD, KEV and EPSS keep their own terms and are downloaded at run time, not stored in the repo. **CIS Benchmark content must not be committed.** See [NOTICE](NOTICE).
