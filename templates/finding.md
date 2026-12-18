---
id: ENG-2026-014-F007
type: finding
engagement_id: ENG-2026-014
title: "SQL injection in /api/orders search parameter"
summary: "Unparameterised query in order search allows data read."
target: https://app.example.test/api/orders   # must match engagements/ENG-2026-014/scope.yaml
asset_types: [api]
status: open            # open | fixed | accepted | false-positive
severity: high
priority: P2            # computed by tool (doc 02), not by the model
sla_due: 2027-01-17
cve_ids: []
cwe: [CWE-89]
controls: {nist_800_53: [si-10], asvs: [V1.2.4], wstg: [WSTG-INPV-05]}
attack: [T1190]
evidence_refs: [evidence/F007-req-resp.sha256]
approved_by: "jane.reviewer"   # approver of the verifying test call
source: internal
source_version: "ENG-2026-014 report draft 1"
license: internal
retrieved_at: 2026-12-18
---

## Description
What is wrong, in two or three sentences. No payloads beyond what is needed to reproduce.

## Verification
The approved, non-destructive check and its observed result. Reference evidence by path.

## Remediation
Concrete fix (parameterised queries / ORM binding), with ASVS requirement as acceptance criterion.

## Re-test
Empty until fixed. Re-test date, tool run ID, evidence path.
