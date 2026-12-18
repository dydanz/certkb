---
id: va:go-service-recon
type: va-check
title: Reconnaissance checklist for a Go service on Linux (authorized VA)
summary: "Safe, scoped recon of a Go HTTP/gRPC service and its Linux host: exposure, versions, debug endpoints, TLS, dependencies."
source: internal
source_url: https://owasp.org/www-project-web-security-testing-guide/
source_version: "2026.12"
license: internal
retrieved_at: 2026-12-18
review_by: 2027-06-18
tlp: clear
languages: [go]
os: [linux, container]
frameworks: [net/http, grpc, gin]
domains: [va, network, auth]
phases: [recon]
cwe: [CWE-200, CWE-306, CWE-16]
tags: [recon, exposure, pprof, wstg-info]
---
# Reconnaissance checklist for a Go service on Linux

## Gate: scope first
- Only targets listed in the engagement `scope.yaml`, inside its time window. The scope-guard hook blocks anything else; do not work around it.
- Recon is passive or low-rate. No credential guessing, no exploit payloads, no load tests in this phase.

## Exposure map
- Listening ports and owners (on the host, with access): `ss -tlnp`. From outside, a scoped TCP connect scan of the listed hosts only, at a low rate.
- Typical Go service ports: the main HTTP/gRPC port, a separate admin/metrics port (often `:9090`, `:8081`), and `net/http/pprof` when imported. Admin ports must not be reachable from untrusted networks.
- gRPC: check whether server reflection is enabled (`grpcurl -plaintext host:port list`). Reflection on an external listener exposes the whole API surface.

## Fingerprint versions (to feed cve_lookup)
- With host access: `go version -m <binary>` lists the Go toolchain version and every module with its version. This is the most reliable input for vulnerability matching.
- From outside: `Server` headers are usually absent in Go (`net/http` sends none by default); frameworks and reverse proxies may add them. Error pages and 404 bodies (`404 page not found` is the `net/http` default) hint at the stack.
- Then: `cve_lookup {"ecosystem":"go","package":"stdlib","version":"<go version>"}` and once per module of interest.

## Debug and info leaks
| Check | Request | Finding if |
|---|---|---|
| pprof | `GET /debug/pprof/` | 200 from an untrusted network (heap profiles can leak secrets; CPU profiles are a DoS lever) |
| expvar | `GET /debug/vars` | 200: exposes cmdline and memstats, often env-derived config |
| metrics | `GET /metrics` | Reachable externally with labels revealing internal hosts or users |
| health | `GET /healthz`, `/readyz` | Returns dependency details (DB host, versions) |
| panics | malformed JSON, oversized header | Stack trace or file paths in the response body |

## TLS and transport
- Run the TLS checks in va:tls-misconfig against every listener, including internal ones.
- HTTP/2 enabled on a public listener: confirm the Go version includes the fixes for the HTTP/2 rapid reset and CONTINUATION flood issues (look them up with cve_lookup by ID).

## Authentication surface
- List endpoints that respond without credentials. Compare with the API spec: an undocumented route that answers 200 is a finding.
- JWT handling: check that `alg` is pinned server-side and that expired tokens are refused (send an expired, validly signed test token you were given, never a forged one).

## Output
Record each observation with target, request, response excerpt (redacted), time and the check ID from this page. Prioritize with the policy in knowledge/policy/severity-and-sla.md.
