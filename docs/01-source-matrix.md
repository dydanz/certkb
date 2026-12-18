# 01 — Source Matrix

## Integration tiers

| Tier | Where it lives | Use when | Token cost |
|---|---|---|---|
| **S: Static** | `.claude/knowledge/**` Markdown, loaded by `CLAUDE.md` pointers or a skill | Small, slow-changing, curated: policies, methodology checklists, severity/SLA tables, schema cheat-sheets | Paid every time it loads, so keep each file under ~2k tokens |
| **R: Retrieved** | Vector + keyword (BM25) index over chunked records, behind a read-only MCP `search_*` tool | Large and fairly stable: hardening rules, ATT&CK techniques, ASVS/WSTG items, CWE, historical CVE corpus | Only the top-k chunks |
| **L: Live** | MCP server that calls the upstream API or a local mirror DB | Fast-changing or point lookups: one CVE's current scores, KEV status, EPSS, package advisories | One compact JSON per call |

Rule of thumb: if a fact can change in under a week, it is **L**. If the corpus is over
~50 docs, it is **R**. Otherwise **S**.

## Domain 1 — System and infrastructure hardening

| Source | Update cadence | Format | Tier | Notes |
|---|---|---|---|---|
| NIST SP 800-53 Rev 5 + SP 800-53B baselines (OSCAL) | A few times a year (`usnistgov/oscal-content` v1.6.0) | OSCAL JSON/YAML/XML | R (controls), S (baseline index) | Use OSCAL, never the PDF. Control IDs (`ac-2`, `cm-6`) are the shared key every other source maps to |
| DISA STIGs + SRGs | Quarterly release cycle | XCCDF 1.1/1.2 XML (zip), SCAP 1.3 | R | Each `Rule` → one record: `vuln_id`, `rule_id`, severity CAT I/II/III, `check`, `fix`, CCI → 800-53 mapping |
| ComplianceAsCode (OpenSCAP content) | About monthly (v0.1.83) | YAML rule sources → XCCDF/OVAL, Ansible, Bash, Kubernetes remediations | R | Best open, machine-readable source of "check + fix" per rule. Rule YAML already references CIS/STIG/800-53 IDs |
| CIS Benchmarks | Per product, irregular | PDF (free); XCCDF/OVAL, CIS-CAT for SecureSuite members | R, **private index only** | CIS terms forbid redistribution. Keep distilled records in a private store, never in a public repo. Store CIS rule IDs plus your own paraphrase |
| CIS Controls v8.1 | Rare | XLSX/PDF, OSCAL mappings | S | Small; good top-level index |
| Kubernetes: CIS K8s Benchmark, NSA/CISA Kubernetes Hardening Guide, Pod Security Standards | PSS follows K8s minor releases | PDF / docs Markdown | R, plus policy-as-code | Turn into Kyverno/OPA-Gatekeeper policies. The agent reads policy results, not PDFs |
| Container: CIS Docker Benchmark, NIST SP 800-190 | Rare | PDF | R | Pair with scanner rule packs (e.g. Trivy misconfiguration checks, which are open YAML/Rego) |
| Cloud: CIS AWS/Azure/GCP foundations, provider security baselines (AWS Foundational Security Best Practices, Azure Security Benchmark / MCSB, Google Cloud security foundations) | Per release | Docs, JSON control lists | R | Open-source checkers (Prowler, ScoutSuite, Steampipe mods) already encode these as checks. Ingest their check metadata |

### Distilling long PDF baselines into LLM-sized rule snippets

1. **Prefer the machine format** (OSCAL, XCCDF, ComplianceAsCode YAML). Parse a PDF only when nothing else exists.
2. **One rule = one record.** Extract `id`, `title`, `severity`, `applies_to`, `rationale` (≤ 2 sentences), `audit` (exact command or query), `remediation` (exact command, config key or policy), `references` (800-53 / CCI / CIS IDs). Use the template [`templates/hardening-rule.md`](../templates/hardening-rule.md).
3. **Normalise severity** into one scale: STIG CAT I→high, CAT II→medium, CAT III→low; CIS Level 1/2 is a *profile*, not a severity.
4. **Drop boilerplate**: shared "rationale" paragraphs, default-value tables, copyright headers. The target is 120–300 tokens per rule.
5. **Crosswalk by 800-53 control ID.** Build `crosswalk.json` (`ac-2` → STIG IDs, CIS IDs, ComplianceAsCode rule IDs) so the agent hops between frameworks without loading them.
6. **Keep the commands verbatim** and in fenced blocks. Never paraphrase a command or config value.
7. **Validate**: re-run the distiller when the upstream version changes, diff by `content_hash`, and spot-check 5% of changed rules by hand.
8. **Policy-as-code beats prose.** Where a rule can be a Rego, Kyverno or Sigma rule, store the code and a one-line summary. The agent reasons over pass/fail output.

## Domain 2 — Vulnerability assessment and CVE intelligence

| Source | Update cadence | Format | Tier | Notes |
|---|---|---|---|---|
| **NVD CVE API 2.0** (schema 2.2.4) | Continuous | JSON REST, `lastModStartDate`/`lastModEndDate` paging | **L** (MCP lookup) + local mirror | Includes CVSS v4.0/3.1/3.0/2, **`ssvcV203`** and **`affected`** (Affected v1.0), CPE configurations, `cisaExploitAdd`/`cisaActionDue` |
| NVD CVE Change History API | Continuous | JSON | Pipeline only | Drives incremental sync and audit of score changes |
| **CVE List V5** (`CVEProject/cvelistV5`) | Every few minutes (git) + hourly/daily zip deltas | CVE Record Format **5.2.0** JSON | Local mirror → L | Authoritative CNA data before NVD enrichment, including CISA ADP **Vulnrichment** (SSVC, CVSS, CWE) in `containers.adp[]` |
| **CISA KEV** | Weekdays, as needed | JSON + CSV + JSON Schema | **L** (tiny; also cached) | 1,853 entries as of 2026-12-17. Key fields: `dateAdded`, `dueDate`, `knownRansomwareCampaignUse`, **`forensicTriage`** (BOD 26-04), `cwes[]` |
| **OSV.dev** | Continuous | OSV schema **1.9.3** JSON; REST `api.osv.dev/v1` (`/query`, `/querybatch`, `/vulns/{id}`); per-ecosystem `all.zip` bulk export | **L** for package lookups; bulk for offline | Best source for open-source dependency matching (PURL / ecosystem + version ranges). Aggregates GHSA, PyPA, Go, RustSec and others |
| GitHub Advisory Database | Continuous | OSV JSON in git (`github/advisory-database`) | Via OSV | Already in OSV; mirror directly only if you need GHSA-only fields |
| **FIRST EPSS** | Daily | gzip CSV bulk (`epss.empiricalsecurity.com`) + JSON API (`api.first.org/data/v1/epss`) | **L** | Exploit probability; join on CVE ID. Store only score and percentile with date |
| **CERT/CC SSVC** | Releases (2026.10.0) | Python lib + JSON decision tables | S (decision table) + code | NVD `ssvcV203` gives CISA's decision-point values (exploitation, automatable, technical impact), not a decision. Add your asset's Mission & Well-being and compute Track / Track* / Attend / Act locally |
| CWE / CAPEC | 2–4 times a year | XML/CSV | R | Weakness context for remediation guidance |
| Vendor advisories (CSAF 2.0 / VEX) | Per vendor | CSAF JSON | L or R | Use CSAF provider metadata (`provider-metadata.json`) and **VEX** to suppress non-exploitable findings |

## Domain 3 — Authorized pentest and threat modeling

| Source | Update cadence | Format | Tier | Notes |
|---|---|---|---|---|
| **MITRE ATT&CK** (Enterprise, Cloud, Containers, ICS, Mobile) | About twice a year (STIX v20.1) | STIX 2.1 JSON | R | One record per technique/sub-technique: ID, tactic, detection, mitigations (M-IDs), data sources |
| MITRE D3FEND | Releases | OWL/JSON-LD, CSV | R | Maps defensive techniques to ATT&CK, useful for remediation |
| MITRE ATLAS | Releases | YAML | R | Threats to the AI agent itself |
| **OWASP ASVS 5.0.0** | Rare | CSV/JSON/Markdown | R (requirements), S (chapter index) | Verification requirement IDs are the remediation and acceptance key for web apps |
| **OWASP WSTG** (stable v4.2 + `latest`) | Continuous (latest) | Markdown in git | R | Test-case IDs (`WSTG-INPV-05`) give a repeatable test catalogue |
| OWASP MASVS / MASTG | Releases | Markdown | R | Mobile |
| OWASP Top 10 (Web, API, LLM Apps) | Every few years | Markdown | S | Short; good for reports |
| PTES | Static | Wiki/Markdown | S | Phase structure (pre-engagement → reporting); distil to a one-page checklist |
| NIST SP 800-115 | Static | PDF | S (distilled) | Assessment planning and rules-of-engagement language |
| STRIDE / LINDDUN / PASTA, OWASP Threat Modeling Cheat Sheet | Static | Markdown | S | Threat-model templates |

## Domain 4 — Agent platform (Claude)

| Source | Cadence | Format | Tier | Notes |
|---|---|---|---|---|
| MCP specification (2026-07-28) | Dated releases | Markdown + JSON Schema | S (summary) | Tool annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) are hints only, not enforcement |
| Claude Code docs: skills, plugins, hooks, settings permissions, subagents | Frequent | Markdown | Look up live (docs MCP) | Do not freeze these into static knowledge; they change quickly |
| OWASP Top 10 for LLM Applications, MITRE ATLAS | Yearly / releases | Markdown, YAML | S | Prompt-injection and excessive-agency controls; see doc 04 |
