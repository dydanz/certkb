# 05 — Authorized Assessment and Threat-Modeling Workflow

A high-level structure the agent follows. It is a workflow and mapping scheme, not an
exploitation playbook. Every phase that touches a target is gated by doc 04 (B, C).

## Phases and gates

| Phase | Framework anchor | Agent role | Gate |
|---|---|---|---|
| 0. Pre-engagement | PTES pre-engagement, NIST SP 800-115 §3 | Draft `scope.yaml`, rules of engagement, contacts, test windows | **Human signs scope.** Hook refuses all non-read tools until `scope.yaml` exists and its hash is recorded |
| 1. Threat model | STRIDE / PASTA, OWASP Threat Modeling Cheat Sheet, ATT&CK | Build a data-flow summary, list threats per element, map to ATT&CK techniques and ASVS requirements | Human reviews the threat list and prioritised test plan |
| 2. Recon (passive) | PTES intelligence gathering, ATT&CK Reconnaissance (TA0043) | Inventory from provided asset lists, SBOMs, cloud config exports; CVE/KEV/OSV matching | `read` / `observe` tools only |
| 3. Vulnerability analysis | WSTG test cases, ASVS levels, STIG/CIS rules, CVE intel | Map assets to rules and test cases; produce a test matrix (asset × test ID × tool) | Human approves the matrix; each `active` call is still approved individually |
| 4. Verification | WSTG, PTES exploitation (*verification only*) | Run approved, non-destructive checks that confirm presence or absence | Per-call approval; stop conditions (doc 04 C6) |
| 5. Remediation mapping | ASVS req IDs, STIG/CIS fix text, 800-53 controls, D3FEND, ATT&CK mitigations | For each finding: root cause (CWE), fix, control mapping, priority/SLA (doc 02) | Human reviews the report draft |
| 6. Re-test and close | ASVS acceptance, WSTG re-run | Re-run the same check, attach evidence, set `fixed` | Evidence required (doc 04 E4) |
| 7. Lessons | — | Write sanitised, generic lessons to the KB through a reviewed pull request | Human merges |

## Finding → framework mapping keys

One finding links outward through IDs only. The agent loads the linked records on demand:

```yaml
finding:
  id: ENG-2026-014-F007
  cwe: [CWE-89]
  cve_ids: []
  wstg: [WSTG-INPV-05]
  asvs: [V1.2.4]          # use ASVS 5.0.0 IDs
  attack: [T1190]
  nist_800_53: [si-10]
  d3fend: [D3-IV]          # example id; resolve from your D3FEND corpus
  priority: P2
```

## Threat-model output template (compact)

```markdown
| Element | STRIDE | Threat | ATT&CK | Existing control | Gap | Test (WSTG/ASVS/STIG) |
|---|---|---|---|---|---|---|
| API gateway | S | Token replay | T1550.001 | mTLS + short TTL | No nonce | WSTG-SESS-… / ASVS V… |
```

Keep one row per threat, and keep the whole table under ~60 rows. Larger systems get one table per trust boundary.

## What the agent must not do

- Expand scope by inference ("this subdomain probably belongs to the client").
- Chain from a verified issue into further access without a new approval.
- Run destructive, denial-of-service, social-engineering or persistence techniques. These are out of scope for the agent by policy; humans run them under separate authorisation if ever.
- Store or reuse credentials found during testing. Report them and stop.
