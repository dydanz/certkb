---
id: va:tls-misconfig
type: va-check
title: TLS misconfiguration checks
summary: Verify protocol versions, cipher suites, certificate chain and hostname, HSTS and mTLS behavior on a listener without disruptive testing.
source: internal
source_url: https://owasp.org/www-project-web-security-testing-guide/
source_version: "2026.12"
license: internal
retrieved_at: 2026-12-18
review_by: 2027-06-18
tlp: clear
os: [linux, container, kubernetes]
domains: [crypto, network, va]
phases: [recon, review]
cwe: [CWE-295, CWE-326, CWE-327, CWE-319]
tags: [tls, certificates, hsts]
---
# TLS misconfiguration checks

## Protocol versions
- `openssl s_client -connect host:443 -tls1_1 </dev/null` must fail; TLS 1.0 and 1.1 are deprecated (RFC 8996).
- `-tls1_2` and `-tls1_3` should succeed. A Go `crypto/tls` server defaults to a minimum of TLS 1.2 in current releases unless `MinVersion` is lowered in code.
- Plain HTTP on the same service: must redirect to HTTPS or be disabled; finding if credentials or tokens are accepted over HTTP (CWE-319).

## Cipher suites (TLS 1.2)
- Enumerate with `nmap --script ssl-enum-ciphers -p 443 host` (scoped hosts only).
- Finding: CBC-mode suites with SHA-1, RSA key exchange (no forward secrecy), 3DES, RC4, export or NULL suites.
- TLS 1.3 suites are fixed by the protocol; nothing to tune.

## Certificate
- Chain completeness: `openssl s_client -connect host:443 -servername host -showcerts`; verification result must be `0 (ok)`.
- Hostname matches SAN; key at least RSA 2048 or ECDSA P-256; not expired; not expiring within the renewal window you operate (for example 30 days).
- Self-signed or private CA on an internet-facing listener is a finding unless clients pin it deliberately.

## HSTS and headers
- `Strict-Transport-Security: max-age>=15552000` on HTTPS responses for browser-facing apps; `includeSubDomains` only when every subdomain serves HTTPS.

## Client certificates (mTLS)
- If the service is meant to require mTLS: a handshake with no client cert must fail. In Go this means `ClientAuth: tls.RequireAndVerifyClientCert`; `RequestClientCert` or `VerifyClientCertIfGiven` accept clients without a certificate.

## Code-side causes in Go
- `InsecureSkipVerify: true` in a `tls.Config` used by HTTP or gRPC clients disables server verification (see coding rule go:tls-config).
- Custom `VerifyPeerCertificate` that does not check the chain.
