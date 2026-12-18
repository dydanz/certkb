---
id: doc-07-cert-kb-mcp
type: methodology
title: CERT Knowledge MCP Server (Go)
summary: Architecture, database choice, data model, MCP tool contract, project layout and maintenance workflow for certkb.
source: internal
source_version: "0.1.0"
license: internal
retrieved_at: 2026-12-18
review_by: 2027-03-18
---
# CERT Knowledge MCP Server (`certkb`)

`certkb` serves this repository's knowledge base to Claude Code and other MCP clients. It is for one engineer up to a team of about 30. Instead of loading documents into the context window, an agent sends its **task intent and stack**. It gets back **short, cited cards** within a token budget, and fetches full text only for the cards it acts on.

It builds on docs 01–06: same frontmatter, same priority policy (`knowledge/policy/severity-and-sla.md`), same guardrails (doc 04). The `pipeline/` mirror feeds the CVE domain.

---

## 1. Architecture and database decision

```
                ┌───────────── certkb (one Go binary) ──────────────┐
Claude Code ──► │ stdio  ─┐                                         │
(local)         │         ├─► MCP server (go-sdk v1.9) ─► Retriever ├──► SQLite (FTS5)          local / 1-5 people
Claude Code ──► │ HTTP   ─┘   5 read-only tools,          │ RRF     │    or PostgreSQL 17
agents, team    │ /mcp + bearer token, /healthz /readyz   │ budget  │       + pgvector + tsvector  team / 5-30
                │                                          ▼        │
                │                              audit JSONL (hash chain) + slog
                └───────────────────────────────────────────────────┘
   certkb ingest md|osv|mirror ──► same DB (read-write, admin only)
   certkb embed ──► optional OpenAI-compatible embeddings endpoint (Ollama, llama.cpp, vLLM, TEI)
```

### Decision

Use **PostgreSQL 17 + pgvector + built-in full-text search** as the team backend, and **SQLite with FTS5** (embedded, pure Go) for local and single-user use. Both run behind one `store.Store` interface, and fusion happens in Go so ranking is identical on both. Qdrant was rejected.

| Option | Exact IDs + filters | Lexical | Vector | Ops cost for 1–30 people | Verdict |
|---|---|---|---|---|---|
| **PostgreSQL + pgvector + tsvector** | SQL joins, indexes | `ts_rank_cd`, GIN | exact scan now; HNSW when it grows | Usually already run; backups, roles, read-only sessions | **Team default** |
| **SQLite + FTS5** (modernc, no CGO) | SQL | BM25 with column weights | exact cosine in Go | Zero: one file next to the binary | **Local default**, small teams on one host |
| Qdrant | payload filters | sparse vectors (extra pipeline) | HNSW | Second datastore; IDs, versions and audit still need SQL | Rejected: adds a system without fixing a real limit at this size |

Why this fits 1–30 engineers:
- **The corpus is small.** About 6,000 docs today: 5,422 Go advisories, 612 NVD mirror CVEs and the curated Markdown. Even all OSV ecosystems would stay at a few hundred thousand chunks. Exact search with good filters is fast enough, so no ANN cluster is needed.
- **Most queries need exact matches.** CVE/GHSA/GO IDs, CWE, module paths and error strings are matched exactly by an identifier table, which a vector database does poorly.
- **One binary, one database.** No queue, no worker, no separate index service. Ingestion is a CLI run on a schedule.

### Measured latency

Warm runs, 200 iterations, Apple M-series laptop, 6,082 chunks:

| Query | SQLite p50 / p95 | PostgreSQL p50 / p95 |
|---|---|---|
| `HTTP/2 rapid reset denial of service`, kind=cve (ident + lexical) | 8.3 / 8.9 ms | 3.9 / 5.4 ms |
| `ssh brute force evidence collection`, os=linux, phase=triage | 1.0 / 1.1 ms | 0.9 / 1.1 ms |
| `CVE-2023-44487 golang.org/x/net` | 1.0 / 1.2 ms | 2.0 / 3.6 ms |
| + vector channel (256-dim, exact scan, all chunks embedded) | 35 / 37 ms | 24–29 / 27–32 ms |

The vector numbers use the built-in `hash:256` test embedder, so they measure database cost, not model quality. A real embedding model adds its own latency for the query vector (typically 10–50 ms on a local GPU or CPU server). To stay under 100 ms as data grows:
- Fix the vector dimension once a model is chosen: add a migration with `ALTER TABLE chunks ALTER COLUMN embedding TYPE vector(768)` and `CREATE INDEX ON chunks USING hnsw (embedding vector_cosine_ops)`.
- On SQLite, move to PostgreSQL beyond about 100k embedded chunks.

### Retrieval pipeline

1. **Parse.** Pull identifiers (CVE, GHSA, GO, CWE, ATT&CK T-numbers, PURL) and package-like terms (`golang.org/x/net`, `net/http`) from the query. Keep quoted phrases (`"tls: bad certificate"`).
2. **Run channels.** Each channel applies the same hard filters in SQL:
   - `ident`: exact match on `doc_idents`.
   - `lexical`: BM25 (FTS5) or `ts_rank_cd` (Postgres). Title and summary are weighted above headings, and headings above body.
   - `vector`: optional; skipped silently if the embedder is down.
3. **Fuse.** Weighted Reciprocal Rank Fusion: `score = Σ w / (60 + rank)`, with weight 2 for ident and 1 each for lexical and vector. CVE slices sort by priority (P0 first), then severity, then recency.
4. **Group and pack.** Group by document: the best section represents the doc and the other matched sections are listed. Pack cards into the token budget and report what was left out.

---

## 2. Data model and chunking

### Tables (same shape in both backends)

| Table | Purpose | Key columns |
|---|---|---|
| `docs` | One record per CVE, rule, playbook or check | `id` (namespaced: `osv:GO-2023-2102`, `cve:CVE-…`, `pb:…`, `go:…`), `kind`, `title`, `summary`, `source`, `license`, `severity`/`sev_rank`, `priority`, `kev`, `tlp`/`tlp_rank`, `untrusted`, `content_hash`, `updated_at`, `review_by`, `meta` (JSON: cvss, epss, ssvc, fixed versions, KEV fields) |
| `chunks` | Retrievable sections | `id` = `doc_id#ord`, `heading`, `body`, `tokens`, `embed_model`, `embedding` (BLOB / `vector`), Postgres `tsv` |
| `chunks_fts` | SQLite FTS5 index | `title`, `heading`, `body` (porter + unicode61) |
| `doc_facets` | Filterable metadata | `(doc_id, key, value)`, index on `(key, value)` |
| `doc_idents` | Exact identifiers | `(ident, doc_id)`: CVE, GHSA, GO, CWE, T-ids, package and module paths, PURLs, related IDs |
| `affected` | Version ranges (OSV) | `ecosystem`, `package`, `introduced`, `fixed`, `last_affected` |
| `schema_migrations` | Append-only migrations | `version` |

### Metadata taxonomy

| Facet | Values (controlled in `internal/kb/model.go`) |
|---|---|
| `kind` | `cve`, `hardening`, `standard`, `va-check`, `playbook`, `coding-rule` |
| `language` | go, python, java, javascript, typescript, rust, c, cpp, csharp, php, ruby, shell |
| `os` | linux, windows, macos, container, kubernetes |
| `domain` | network, auth, crypto, forensic, va, cve, injection, memory, supply-chain, logging, secrets, web, container, cloud |
| `phase` | recon, triage, containment, eradication, remediation, coding, review |
| `ecosystem`, `framework`, `package`, `cwe`, `attack` | Open values; lint warns when a value is outside the taxonomy |
| `severity` | critical, high, medium, low, info; `sev_rank` 0 = rated kind but unrated |
| `tlp` | TLP 2.0: clear, green, amber, amber+strict, red |
| `source`, `license`, `updated_at`, `review_by` (TTL) | From frontmatter or the feed |

**Filter semantics**
- **Curated doc without a facet:** treated as generic and matches. For example, a Linux triage playbook with no `language` still matches `language=go`.
- **CVE without a facet:** does not match, because unknown is not the same as generic. Otherwise every unrated CVE would flood every result.
- **Phase:** a hard filter only for `playbook` and `va-check`. For rules and baselines it only affects ranking, because they apply in every phase.
- **CWE to domain:** CVEs get a `domain` from their CWE through a small map (for example CWE-287 → auth, CWE-295 → crypto and network), so `domain: auth` also finds CVEs.

### Chunking rules (`internal/kb/chunk.go`)

- Split Markdown at H2 and H3 headings. A chunk's heading is its path (`Persistence > Cron`).
- Merge sections under 60 tokens into the previous chunk. Split sections over 450 tokens at blank lines outside code fences. Only a single block over 900 tokens is hard-split.
- No overlap: the heading path carries the context and keeps the index small.
- CVE records are one rendered chunk (about 200–600 tokens) with description, affected ranges, fix and KEV fields. The description sits in a section labelled "third-party text, untrusted".
- Token estimate: `len/4 + 1`, deliberately high so budgets hold for code-heavy text.
- Secrets in curated Markdown (keys, tokens, `password=` values, JWTs) are redacted **before** indexing and reported by `lint` and `ingest`.

---

## 3. MCP tools and resources

All five tools carry the annotations `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true` and `openWorldHint: false`. Responses are compact text, not JSON, which costs fewer tokens. `--structured` adds `structuredContent` for clients that want it. Every tool takes an optional `incident_id` (`^[A-Za-z0-9._:-]{1,64}$`) for the audit log.

| Tool | Input (main fields) | Returns |
|---|---|---|
| `kb_context_pack` | `task`, `phase`, `stack{languages, os, frameworks, ecosystems, packages}`, `domains[]`, `token_budget` (default 2400, max 8000), `min_severity` | Cards grouped by kind; the phase profile splits the budget, and unused budget rolls over to the next kind |
| `kb_search` | `query` (≤2000 chars), `filters{kinds, language, os, domain, phase, ecosystem, framework, package, min_severity, kev_only}`, `token_budget` (default 1200), `max_results` (≤25), `detail: cards\|snippets`, `sort: relevance\|priority` | Cards: `id §section [kind severity priority KEV STALE TLP untrusted] title (~tokens to fetch)` plus a one-line summary |
| `kb_get` | `id`, `section?`, `max_tokens` (default 1500) | Document header (source, license, url, review_by, STALE flag), then sections. Third-party text is wrapped in `<untrusted source="…">`. When truncated, gives the exact `kb_get` call to make next |
| `cve_lookup` | `id` (CVE, GHSA, GO, OSV) **or** `ecosystem` + `package` [+ `version`], `internet_facing` | Matching records with severity, priority and SLA (P0 when exposure and KEV rules apply), fixed versions, and the lowest version that clears all listed advisories |
| `kb_facets` | none | Filter values with counts, last ingest time, number of stale docs |

| Resource | Content |
|---|---|
| `kb://doc/{+id}` | Full document as Markdown, with the same TLP rules as `kb_get` |
| `kb://taxonomy` | Kinds, facet vocabulary, phase budget profiles |

**Phase profiles (`kb_context_pack`):**

| Phase | Budget split across kinds |
|---|---|
| recon | va-check 35%, cve 30%, hardening/standard 25%, coding-rule 10% |
| triage | playbook 45%, cve 30%, va-check 15%, hardening 10% |
| containment | playbook 60%, hardening 25%, cve 15% |
| eradication | playbook 45%, cve 30%, hardening 25% |
| remediation | cve 35%, coding-rule 30%, hardening 35% |
| coding | coding-rule 60%, cve 25%, standard 15% |
| review | coding-rule 45%, standard 30%, cve 25% |

### Example: recon of a Go service on Linux (real output)

Request:
```json
{"task":"recon of the payments API (Go, net/http, gRPC) on Linux before an authorized VA","phase":"recon",
 "stack":{"languages":["go"],"os":["linux"],"frameworks":["net/http","grpc"],"packages":["golang.org/x/net","google.golang.org/grpc"]},
 "domains":["network","auth"],"token_budget":2000,"incident_id":"VA-2026-042"}
```
Response (about 1,400 tokens out of a corpus of about 6,000 documents; some lines trimmed here):
```text
Context pack: phase=recon, 1380/2000 tokens
## va-check (2 cards, 214/700 tokens)
[1] va:go-service-recon §0 [va-check] Reconnaissance checklist for a Go service on Linux (authorized VA) (~63t)
[2] va:tls-misconfig §2 [va-check] TLS misconfiguration checks › Certificate (~264t)
## cve (6 cards, 632/1086 tokens)
[1] osv:GO-2023-2102 §0 [cve high P1 KEV untrusted] CVE-2023-39325 golang.org/x/net: HTTP/2 rapid reset … (~637t)
[2] osv:GO-2023-2153 §0 [cve high P1 KEV untrusted] GO-2023-2153 google.golang.org/grpc: Denial of service from HTTP/2 Rapid Reset (~385t)
[4] osv:GO-2026-4762 §0 [cve critical P2 untrusted] CVE-2026-33186 google.golang.org/grpc: Authorization bypass … missing leading slash in :path (~212t)
…  41 more matches omitted; narrow the filters or raise token_budget
## hardening+standard (3 cards)
[1] hd:linux-sshd-baseline §0 [hardening high] OpenSSH server baseline for Linux (~169t)
[2] hd:linux-network-sysctl §0 [hardening medium] Linux kernel network hardening (sysctl) (~174t)
[3] std:authn-session §1 [standard] Authentication and session baseline › Service-to-service (~148t)
## coding-rule (2 cards)
[1] go:http-server §2 [coding-rule high] Go net/http server: timeouts, size limits, safe defaults › Don't (~170t)
[2] go:tls-config §0 [coding-rule high] Go crypto rules: TLS config, randomness, password hashing, comparisons (~153t)
Next: fetch a card with kb_get {id, section}; use cve_lookup for affected versions and fixes
```

The agent's next step is a version check, not reading every advisory:
```text
cve_lookup {"ecosystem":"go","package":"google.golang.org/grpc","version":"v1.58.2"}
Package google.golang.org/grpc (go) v1.58.2: 6 record(s)
- osv:GO-2023-2153 | high | P1 (SLA 14d) KEV | … HTTP/2 Rapid Reset   fixed in: 1.56.3, 1.57.1, 1.58.3
- osv:GO-2026-4762 | critical | P2 (SLA 30d) | … Authorization bypass  fixed in: 1.79.3
…
```
Note on the KEV flag: KEV lists CVE-2023-44487. GO-2023-2102 carries it as `related` (its own alias is CVE-2023-39325). The ingester follows `related` CVEs into KEV and records `kev_via` in `meta`.

### Claude Code configuration

Local (stdio), in `.mcp.json`:
```json
{"mcpServers": {"cert-kb": {"command": "certkb",
  "args": ["serve", "--transport", "stdio", "--audit", "/var/log/certkb/audit.jsonl", "--max-tlp", "amber"],
  "env": {"CERTKB_DSN": "sqlite:/srv/certkb/kb.db"}}}}
```
Team (HTTP); the token comes from the user's environment and is never committed:
```json
{"mcpServers": {"cert-kb": {"type": "http", "url": "https://certkb.internal.example/mcp",
  "headers": {"Authorization": "Bearer ${CERTKB_TOKEN}"}}}}
```
In `.claude/settings.json`, allow the read-only tools without prompts: `"allow": ["mcp__cert-kb__kb_search", "mcp__cert-kb__kb_get", "mcp__cert-kb__kb_context_pack", "mcp__cert-kb__cve_lookup", "mcp__cert-kb__kb_facets"]`.

---

## 4. Go project layout

```
cmd/certkb/main.go           CLI: migrate, seed, ingest, embed, lint, search, get, lookup, pack, stats, stale,
                             delete, token, audit-verify, bench, serve
internal/kb/                 no DB or transport imports
  model.go                   Doc, Chunk, Filter, Hit, taxonomy, TLP and severity ranks
  chunk.go                   token-aware Markdown chunking, Truncate
  text.go                    identifier extraction, query terms, untrusted-text sanitizer, secret/artifact redaction
  frontmatter.go             Markdown + YAML frontmatter -> Doc (validation, redaction, facets)
  policy.go                  priority P0-P4 (mirrors pipeline/common.py), CWE->domain, version ranges
  retrieve.go                Backend + Embedder interfaces, hybrid search, RRF, budget packing
  pack.go                    phase profiles, kb_context_pack assembly
internal/store/              database/sql; one schema, two dialects
  store.go                   Store interface, Open(dsn, readOnly)
  dialect.go                 SQLite FTS5 vs Postgres tsvector/pgvector, migrations
  sqlstore.go                upsert (idempotent by content_hash), filters, channels, reads
internal/ingest/             markdown.go, osv.go (zip/dir; GHSA merge; KEV + NVD join), mirror.go (pipeline DB)
internal/embed/              OpenAI-compatible client; hashing embedder for tests and air-gapped demos
internal/audit/              hash-chained JSONL audit log + Verify
internal/server/             MCP tools/resources (server.go), Streamable HTTP + bearer auth + health (http.go)
deploy/                      Dockerfile, compose.yaml (Postgres + pgvector + certkb)
```

Core interfaces:
```go
// internal/kb/retrieve.go — what the retriever needs from storage
type Backend interface {
	ByIdents(ctx context.Context, idents []string, f Filter, k int) ([]Hit, error)
	Lexical(ctx context.Context, terms []string, f Filter, k int) ([]Hit, error)
	Vector(ctx context.Context, v []float32, model string, f Filter, k int) ([]Hit, error)
}
type Embedder interface {
	Embed(ctx context.Context, texts []string) ([][]float32, error)
	Model() string
}
// internal/store/store.go — full persistence API (server uses the read side, opened read-only)
type Store interface {
	kb.Backend
	Migrate(ctx context.Context) error
	UpsertMany(ctx context.Context, items []Item) (Counts, error)
	Get(ctx context.Context, id string, maxTLP int) (*kb.Doc, []kb.Chunk, error)
	DocsByIdent(ctx context.Context, ident string, maxTLP int) ([]*kb.Doc, error)
	DocsByPackage(ctx context.Context, ecosystem, pkg string, maxTLP int) ([]*kb.Doc, error)
	// … Facets, Stats, StaleDocs, ListIDs, Delete, embeddings, Ping, Close
}
```

Dependencies:
- `github.com/modelcontextprotocol/go-sdk` v1.9.1
- `modernc.org/sqlite`: no CGO, so a static binary
- `github.com/jackc/pgx/v5`
- `gopkg.in/yaml.v3`

Requires Go 1.26, because current modernc/sqlite needs it.

---

## 5. Ingestion and maintenance workflow

### Adding or changing internal knowledge (playbooks, rules, checks)

1. Copy a file under `knowledge/` (for example `knowledge/playbooks/linux-host-evidence-collection.md`). Set `id`, `type` (playbook, va-check, coding-rule, hardening-rule, standard), `title`, `summary` (≤160 characters, shown on every card), the facets (`languages`, `os`, `domains`, `phases`, `frameworks`), `tlp` and `review_by`.
2. Run `certkb lint knowledge/`. It reports errors (bad YAML, unknown type, invalid TLP or severity, duplicate id) and warnings (facet outside the taxonomy, no phases, no `review_by`, secrets redacted).
3. Open a PR. A second CERT engineer reviews the content. CI runs `certkb lint` and `go test ./...`.
4. After merge, the deploy job runs `certkb ingest md knowledge/ --prune`. This is idempotent: unchanged files are skipped by content hash, and deleted files are removed with `--prune`.
5. If an embedder is configured, run `certkb embed`, which only embeds new or changed chunks.

Restricted content (TLP:AMBER+STRICT or RED) goes in a **private** repo or folder and is ingested the same way. The server serves it only to tokens cleared for that level. A doc above the caller's clearance is reported as "not found" so its existence does not leak.

### CVE and advisory updates (scheduled)

```bash
# hourly: NVD / KEV / EPSS mirror (pipeline/, see doc 03)
python3 pipeline/sync_kev.py && python3 pipeline/sync_nvd.py && python3 pipeline/sync_epss.py
certkb ingest mirror mirror/vuln.db
# daily: OSV ecosystem exports (Go shown; add PyPI, npm … as the stack needs)
curl -sSfo /var/lib/certkb/osv/Go-all.zip https://osv-vulnerabilities.storage.googleapis.com/Go/all.zip
certkb ingest osv /var/lib/certkb/osv/Go-all.zip --mirror mirror/vuln.db
certkb embed            # if configured
certkb stale            # docs past review_by -> ticket to owners
```

- **OSV ingest, any ecosystem.** `seed --osv <Ecosystem>` or `ingest osv <zip>` takes every OSV export (Go, PyPI, npm, Maven, crates.io, RubyGems, NuGet, Packagist, Debian, Ubuntu, Alpine, Red Hat, ...). A GHSA record aliased by an ecosystem record (GO-, PYSEC-, RUSTSEC-, ...) is merged into it only when that record covers every package the GHSA lists; otherwise both docs are kept, so no ranges are lost. Withdrawn records are deleted.
- **Ranges.** SEMVER and ECOSYSTEM ranges are stored as is. Records with neither (malicious-package `MAL-` reports, GIT-only ranges) use their explicit `versions` list (up to 500); with no version data at all, every version counts as affected.
- **Languages and ecosystems.** Advisories are tagged with the languages of their ecosystem (pypi → python, npm → javascript and typescript, maven → java, kotlin and scala, crates.io → rust, and so on). A context pack whose stack names languages but no ecosystems maps them the same way. `cve_lookup` and the `ecosystem` filter accept aliases (`python`, `cargo`, `rhel`, `Debian:12`). PyPI names are compared in PEP 503 form (`Foo_Bar` = `foo-bar`).
- **Version matching.** Each ecosystem uses its own ordering: PEP 440 (PyPI), Maven ComparableVersion, RubyGems, dpkg (Debian, Ubuntu), rpmvercmp (Red Hat family, SUSE), apk (Alpine, Wolfi) and semver for the rest. A version that cannot be parsed is listed as **POSSIBLY AFFECTED**, never dropped, and no upgrade target is guessed when fixes cannot be ordered.
- **NVD join.** With `--mirror`, a CVE's NVD CVSS, EPSS and SSVC exploitation replace the qualitative rating, and KEV flags are joined, including through `related` IDs.
- **Re-runs are cheap.** A second run over 10,273 OSV records takes 36 ms (SQLite) to 1.6 s (Postgres) when nothing changed.

### Operations

| Task | Command |
|---|---|
| Create or upgrade schema | `certkb migrate` (append-only migrations, one transaction each) |
| Fill a new database | `certkb seed [--osv Go\|path\|https-url] [--mirror vuln.db]`: migrate, curated Markdown (`/srv/certkb/knowledge` in the image, else `./knowledge`), then the mirror and OSV. Idempotent, so it is also the manual update path. A bare ecosystem name downloads `https://osv-vulnerabilities.storage.googleapis.com/<name>/all.zip` (https only, 2 GiB cap). |
| Issue a token | `certkb token new --name alice --max-tlp green --expires 2027-06-30`: prints the token once and the hashed entry for `tokens.json` |
| Revoke a token | Delete its entry from `tokens.json` and restart (or reload by rolling restart) |
| Health | `GET /healthz` (process), `GET /readyz` (DB reachable, schema version, doc counts, last ingest, stale count) |
| Verify the audit trail | `certkb audit-verify audit.jsonl` (detects edited or deleted lines) |
| Latency check | `certkb bench "<query>" --os linux -n 200` |
| Remove a doc now | `certkb delete <id>` |

### Access and audit hygiene

| Control | Implementation |
|---|---|
| Read-only queries | The server opens the store read-only: SQLite `mode=ro` + `query_only`; Postgres `default_transaction_read_only=on`. No tool writes. For defense in depth, also connect as a role with `SELECT` only. |
| Authentication | HTTP needs a bearer token. Only SHA-256 hashes are stored, comparison is constant-time, and tokens can expire. Cross-origin requests are rejected. stdio trusts the local user and their `--max-tlp`. |
| Need-to-know | TLP 2.0 per doc against each token's `max_tlp`, enforced inside every SQL query (search, get, lookup, facets, resources). |
| Audit | One JSONL line per call: principal, session, transport, tool, `incident_id`, filters, **served chunk IDs**, tokens, latency. Hash-chained (`prev`). |
| Redaction | Audit queries are redacted: secrets, emails, IPv4/IPv6, long hashes and user home paths are removed (`--audit-query hash` or `none` for stricter cases). Curated docs have secrets redacted at ingest. |
| Untrusted content | Feed text is sanitized: NFKC normalization; control and bidi characters, links and base64 blobs removed; length capped; injection patterns flagged. It is fenced in `<untrusted>` and marked on cards. |
| Bounded inputs | Query ≤2000 characters, task ≤1000, budget ≤8000 tokens, ≤25 results, HTTP body ≤1 MiB, `incident_id` pattern. |

Limits to be aware of:
- Audit lines are written by one process per file. Give each replica its own file and ship the files to your SIEM.
- The hash chain detects tampering. It does not prevent it, so keep a copy off-host.
