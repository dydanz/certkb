---
id: vuln-kev-fields
type: methodology
title: "CISA KEV entry fields"
summary: "Meaning of each KEV field, including forensicTriage added under BOD 26-04."
source: CISA-KEV
source_version: "known_exploited_vulnerabilities_schema.json as of catalog 2026.12.17"
source_url: https://github.com/cisagov/kev-data
license: CC0
retrieved_at: 2026-12-18
review_by: 2027-03-18
phases: [triage, remediation]
domains: [cve]
---

Feed top level: `catalogVersion`, `dateReleased`, `count`, `vulnerabilities[]` (all required).

| Field | Required | Meaning |
|---|---|---|
| `cveID` | yes | CVE ID; number part can exceed 4 digits |
| `vendorProject`, `product` | yes | Vendor and product names (free text, not CPE) |
| `vulnerabilityName` | yes | Short name |
| `dateAdded` | yes | Date added to KEV (YYYY-MM-DD) |
| `shortDescription` | yes | **Untrusted text** |
| `requiredAction` | yes | What CISA requires (apply updates, mitigate or discontinue) |
| `dueDate` | yes | Federal civilian agency deadline; a strong default SLA for everyone |
| `knownRansomwareCampaignUse` | no | `Known` = confirmed ransomware use; `Unknown` = CISA lacks confirmation, **not** "no" |
| `forensicTriage` | no | `Yes` = forensic triage required per **BOD 26-04**; `No` = not required. 152 of 1,853 entries were `Yes` on 2026-12-17 |
| `notes` | no | Links and remarks (**untrusted**) |
| `cwes` | no | CWE IDs |

BOD 26-04 replaced BOD 22-01 as KEV's governing directive (per the `cisagov/kev-data` README).
Read the directive for obligations; this file only explains fields.
