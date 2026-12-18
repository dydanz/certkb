# 02 — Directory and Schema Layout

## Directory tree

```text
repo-root/
├── CLAUDE.md                         # ≤ 60 lines: role, hard rules, pointers to knowledge/index.md
├── .claude/
│   ├── settings.json                 # permissions: deny-by-default for network/exec tools (templates/claude-settings.json)
│   ├── hooks/
│   │   └── scope-guard.py            # PreToolUse: blocks targets outside engagement scope
│   ├── skills/
│   │   ├── cve-triage/SKILL.md       # loads knowledge/vuln/*, calls MCP cve_lookup / kev_status / epss
│   │   ├── hardening-review/SKILL.md # loads knowledge/hardening/index + searches rules
│   │   └── threat-model/SKILL.md     # STRIDE + ATT&CK mapping workflow
│   └── knowledge/                    # TIER S: small, curated, versioned in git
│       ├── index.md                  # table of contents, one line per file (≤ 1k tokens)
│       ├── policy/
│       │   ├── severity-and-sla.md   # severity × SSVC × KEV → SLA table
│       │   ├── rules-of-engagement.md
│       │   └── data-handling.md
│       ├── vuln/
│       │   ├── nvd-api-cheatsheet.md   # NVD schema 2.2.4 field paths
│       │   ├── kev-fields.md           # incl. forensicTriage (BOD 26-04)
│       │   └── ssvc-decision-table.md  # your role's CERT/CC table (to add)
│       ├── hardening/
│       │   ├── index.md              # baselines, versions, crosswalk pointer
│       │   └── crosswalk-summary.md
│       └── methodology/
│           ├── engagement-lifecycle.md
│           └── reporting-format.md
├── corpus/                           # TIER R: generated, not hand-edited (git-ignored or LFS)
│   ├── hardening/
│   │   ├── stig/<benchmark>/<rule_id>.md
│   │   ├── cac/<product>/<rule_id>.md
│   │   └── cis/                      # PRIVATE ONLY: never in a public repo
│   ├── attack/<technique_id>.md
│   ├── asvs/<req_id>.md
│   ├── wstg/<test_id>.md
│   ├── cwe/<cwe_id>.md
│   └── crosswalk.json                # 800-53 control → STIG / CIS / CaC / ASVS IDs
├── mirror/                           # TIER L backing store (SQLite/DuckDB), git-ignored
│   ├── vuln.db                       # cve, cvss, ssvc, affected, kev, epss tables
│   └── state.json                    # sync cursors: lastModEndDate, kev catalogVersion, etag
├── engagements/<engagement-id>/      # per assessment, never shared across engagements
│   ├── scope.yaml                    # authorised targets, windows, approvers (templates/engagement-scope.yaml)
│   ├── findings/<finding-id>.md      # one finding per file (templates/finding.md)
│   ├── notes/session-<n>.md          # compaction summaries
│   └── evidence/                     # raw tool output: hashed, never loaded whole into context
├── pipeline/                         # sync + distil scripts
└── mcp/                              # read-only MCP servers: vuln-intel, kb-search (implemented as certkb: cmd/certkb, doc 07)
```

Placement rules:

- `.claude/knowledge` holds **only** what the agent should know without asking: rules, tables, cheat-sheets. It never holds per-CVE data.
- `corpus/` is generated and rebuildable from upstream plus `pipeline/`. It is indexed, not loaded.
- `mirror/` is a database, queried through MCP tools that return compact JSON.
- `engagements/` isolates customer data, so one engagement's findings never leak into another's context.

## Common frontmatter (all Markdown records)

Machine-validated with [`templates/frontmatter.schema.json`](../templates/frontmatter.schema.json).
A working starter set of these files is in [`knowledge/`](../knowledge/).

```yaml
---
id: stig-rhel9-V-257777          # globally unique, stable, filename-safe
type: hardening-rule             # hardening-rule | control | technique | test-case | advisory | policy | finding | methodology
title: "RHEL 9 must enable FIPS mode"
summary: "Enable FIPS 140-3 mode via fips-mode-setup."   # ≤ 160 chars; used in search results
source: DISA-STIG                # NIST-OSCAL | DISA-STIG | CIS | CAC | MITRE-ATTACK | OWASP-ASVS | OWASP-WSTG | NVD | CVE5 | CISA-KEV | OSV | EPSS | internal
source_id: V-257777
source_version: "RHEL_9_STIG V2R6"
source_url: https://public.cyber.mil/stigs/
license: public-domain           # public-domain | CC0 | CC-BY-SA-4.0 | Apache-2.0 | restricted-cis | internal
retrieved_at: 2026-12-18
content_hash: sha256:…          # of the normalised body; drives re-index on change
asset_types: [linux-server]      # linux-server | windows-server | k8s-cluster | container-image | cloud-account | web-app | api | network-device | db | saas
platforms: [rhel9]
severity: high                   # critical | high | medium | low | info  (normalised)
controls: {nist_800_53: [sc-13], cci: [CCI-002450], cis: [], asvs: []}
attack: []                       # ATT&CK technique IDs, e.g. [T1552.001]
tags: [crypto, fips]
review_by: 2027-06-18            # static tier only: when a human must re-check it
---
```

Type-specific additions:

| `type` | Extra fields |
|---|---|
| `hardening-rule` | `profile` (CIS L1/L2, STIG MAC), `automated` (bool), `audit_cmd`, `remediation_kind` (config / package / policy-as-code) |
| `advisory` (CVE in corpus or cache) | `cve_id`, `cvss: {version, base_score, vector}`, `ssvc: {decision, exploitation, automatable, technical_impact, role, computed}`, `kev: {in_kev, date_added, due_date, ransomware, forensic_triage}`, `epss: {score, percentile, date}`, `purl[]`, `cpe[]`, `cwe[]`, `priority` (P0–P4), `remediation_sla_days` |
| `finding` | `engagement_id`, `target` (must match scope), `status` (open / fixed / accepted / false-positive), `evidence_refs[]`, `approved_by`, `cve_ids[]`, `priority`, `sla_due` |
| `technique` | `tactics[]`, `platforms[]`, `detections[]`, `mitigations[]` (M-IDs), `d3fend[]` |

## Body convention (≤ 300 tokens per record)

````markdown
## Rationale
One or two sentences.

## Check
```bash
fips-mode-setup --check
```
Expected: `FIPS mode is enabled.`

## Fix
```bash
fips-mode-setup --enable && reboot
```

## References
- NIST SP 800-53 SC-13 · CCI-002450
````

The fixed headings matter. The chunker splits on `##`, and the agent learns where commands live.

## Compact CVE record (Tier L tool output)

The example below is real output of `pipeline/cve_lookup.py --internet-facing`, trimmed.

What the `cve_lookup` MCP tool returns. It is **not** the raw NVD payload, which is 5–50 KB.
Schema: [`templates/cve-compact.schema.json`](../templates/cve-compact.schema.json).

```json
{
  "cve_id": "CVE-2026-76504",
  "as_of": "2026-12-18T00:00:00Z",
  "status": "Analyzed",
  "summary": {"text": "…≤ 400 chars, untrusted…", "trust": "untrusted"},
  "cvss": {"version": "3.1", "base_score": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "source": "nvd@nist.gov"},
  "ssvc": {"version": "2.0.3", "role": "CISA Coordinator", "exploitation": "active", "automatable": "yes", "technical_impact": "total", "decision": null},
  "kev": {"in_kev": true, "date_added": "2026-09-30", "due_date": "2026-10-03", "ransomware": "Unknown", "forensic_triage": "Yes"},
  "epss": {"score": 0.63987, "percentile": 0.99256, "date": "2026-12-17"},
  "affected": [{"vendor": "Cisco", "product": "Cisco Catalyst SD-WAN Manager", "purl": null, "default_status": "unknown", "versions": [{"version": "20.1.12", "status": "affected"}]}],
  "cwe": ["CWE-177"],
  "priority": "P0",
  "remediation_sla_days": 7,
  "refs": ["https://nvd.nist.gov/vuln/detail/CVE-2026-76504"]
}
```

`ssvc.decision` is **not** in NVD data. Live NVD records give the CISA ADP decision-point values
(`exploitation`, `automatable`, `technicalImpact`) only. The final Track / Track* / Attend / Act
decision also needs **Mission & Well-being**, which is a property of *your* asset. Compute it
locally with the CERT/CC SSVC library (2026.10.0) using the asset's mission-impact tag, or leave it
`null`. `pipeline/cve_lookup.py` leaves it `null` and falls back to `exploitation` for priority.

## Priority and SLA model (lives in `knowledge/policy/severity-and-sla.md`)

| Priority | Rule (first match wins) | Default SLA |
|---|---|---|
| P0 | In KEV **and** (`forensic_triage = Yes` **or** ransomware = Known), internet-facing asset | Per BOD 26-04 / KEV `dueDate`, at most 7 days; open an incident triage |
| P1 | In KEV, **or** SSVC = Act, **or** SSVC exploitation = active | min(KEV `dueDate`, 14 days) |
| P2 | SSVC = Attend, **or** CVSS ≥ 9.0, **or** EPSS percentile ≥ 0.95 | 30 days |
| P3 | CVSS 7.0–8.9, **or** SSVC = Track*, **or** exploitation = public_poc | 90 days |
| P4 | Everything else | 180 days / next maintenance cycle |

Tune the numbers to your own policy. The point is that priority is **computed from fields**,
so the agent never guesses it.
