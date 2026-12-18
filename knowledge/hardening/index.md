---
id: hardening-index
type: methodology
title: "Hardening baselines index"
summary: "Which baseline applies to which asset type, and where its distilled rules are searched."
source: internal
source_version: "2026-12-18"
license: internal
retrieved_at: 2026-12-18
review_by: 2027-03-18
phases: [review, remediation]
---

Rules are **not** stored here. Search them with `mcp__kb-search__search` (filter `type: hardening-rule`, `asset_types`, `platforms`)
or fetch by ID with `get_by_id`. Every rule record follows `templates/hardening-rule.md`.

| Asset type | Primary baseline (machine source) | Secondary | Control key |
|---|---|---|---|
| linux-server | DISA STIG (XCCDF) + ComplianceAsCode rules | CIS Benchmark (private index) | NIST 800-53 Rev 5 |
| windows-server | DISA STIG (XCCDF) | CIS Benchmark (private index), Microsoft security baselines | NIST 800-53 Rev 5 |
| k8s-cluster | Pod Security Standards + Kyverno/Gatekeeper policies | CIS Kubernetes Benchmark, NSA/CISA Kubernetes Hardening Guide | NIST 800-53 Rev 5 / 800-190 |
| container-image | Scanner misconfiguration rules (open YAML/Rego) | CIS Docker Benchmark | NIST 800-190 |
| cloud-account | Provider baseline (AWS FSBP, Microsoft MCSB, Google Cloud foundations) via Prowler/Steampipe checks | CIS cloud foundations (private index) | NIST 800-53 Rev 5 |
| web-app / api | OWASP ASVS 5.0.0 + WSTG | OWASP API Top 10 | ASVS requirement IDs |

Cross-framework hops use `corpus/crosswalk.json` (800-53 control → STIG / CIS / ComplianceAsCode / ASVS IDs).
Always quote the rule's `source_version` in findings.
