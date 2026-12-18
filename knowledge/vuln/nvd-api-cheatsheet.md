---
id: vuln-nvd-api-cheatsheet
type: methodology
title: "NVD CVE API 2.0 field cheat-sheet (schema 2.2.4)"
summary: "Where CVSS, SSVC 2.0.3, Affected v1.0 and CISA KEV fields sit in an NVD CVE record."
source: NVD
source_version: "NVD Vulnerability Data API schema 2.2.4"
source_url: https://csrc.nist.gov/schema/nvd/api/2.0/cve_api_json_2.0.schema
license: public-domain
retrieved_at: 2026-12-18
review_by: 2027-03-18
phases: [review]
domains: [cve]
---

Record path: `vulnerabilities[].cve`.

| Need | Path | Notes |
|---|---|---|
| ID, status | `id`, `vulnStatus` | Status values include Received, Awaiting Analysis, Analyzed, Modified, Deferred, Rejected |
| Description | `descriptions[lang=en].value` | **Untrusted text** |
| CVSS | `metrics.cvssMetricV40[]`, `cvssMetricV31[]`, `cvssMetricV30[]`, `cvssMetricV2[]` | Prefer `type: Primary`; score at `cvssData.baseScore`, vector at `cvssData.vectorString` |
| SSVC | `metrics.ssvcV203[].ssvcData` | `role` (e.g. CISA Coordinator), `version` 2.0.3, `options[]` = one-key objects: `exploitation` (none / public_poc / active), `automatable` (yes / no), `technicalImpact` (partial / total). No final decision |
| Affected products | `affected[].affectedData[]` | CVE Affected v1.0: `vendor`, `product`, `packageURL`, `cpes[]`, `defaultStatus`, `versions[]{version, lessThan, lessThanOrEqual, versionType, status}` |
| CPE applicability | `configurations[].nodes[].cpeMatch[]` | Large; skip unless doing CPE matching |
| Weakness | `weaknesses[].description[].value` | `CWE-…` or `NVD-CWE-noinfo` / `NVD-CWE-Other` |
| KEV mirror fields | `cisaExploitAdd`, `cisaActionDue`, `cisaRequiredAction`, `cisaVulnerabilityName` | For full KEV detail (ransomware, forensicTriage) use the KEV feed |

Query parameters used by the sync: `cveId`, `lastModStartDate` + `lastModEndDate` (window ≤ 120 days), `resultsPerPage` (≤ 2000), `startIndex`, `hasKev`. Send the API key in the `apiKey` header.
