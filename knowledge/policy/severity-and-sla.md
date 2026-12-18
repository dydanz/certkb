---
id: policy-severity-sla
type: policy
title: "Vulnerability priority and remediation SLA"
summary: "Deterministic P0–P4 mapping from KEV, SSVC, CVSS and EPSS, with due dates."
source: internal
source_version: "2026-12-18"
license: internal
retrieved_at: 2026-12-18
review_by: 2027-03-18
phases: [triage, remediation]
domains: [cve, va]
---

Priority is **computed by the `cve_lookup` tool** (`pipeline/common.py:priority`). Quote it; do not re-derive it.
This file explains the result to humans. First matching rule wins.

| Priority | Rule | SLA |
|---|---|---|
| P0 | In KEV **and** internet-facing **and** (`forensicTriage = Yes` **or** ransomware = Known) | 7 days, or the KEV `dueDate` if sooner; open an incident triage |
| P1 | In KEV, **or** SSVC decision = Act, **or** SSVC exploitation = active | 14 days, or the KEV `dueDate` if sooner |
| P2 | SSVC = Attend, **or** CVSS ≥ 9.0, **or** EPSS percentile ≥ 0.95 | 30 days |
| P3 | CVSS 7.0–8.9, **or** SSVC = Track*, **or** exploitation = public_poc | 90 days |
| P4 | Everything else | 180 days / next maintenance cycle |

Notes:

- `forensicTriage = Yes` means CISA requires forensic triage for that KEV entry under BOD 26-04. Patching alone does not close it; check for prior compromise.
- SSVC decision needs the asset's Mission & Well-being rating. When it is missing, the tool returns `decision: null` and uses `exploitation` instead.
- If the tool returns `"stale": true`, say so and give the `as_of` time.
- Accepted risk needs a named approver and an expiry date in the finding frontmatter.
