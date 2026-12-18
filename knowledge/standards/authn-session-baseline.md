---
id: std:authn-session
type: standard
title: Authentication and session baseline for internal services
summary: Minimum rules for service and user authentication, tokens and sessions, mapped to ASVS 5.0 chapters.
source: internal
source_url: https://github.com/OWASP/ASVS
source_version: "2026.12"
license: internal
retrieved_at: 2026-12-18
review_by: 2027-06-18
tlp: clear
domains: [auth, crypto]
phases: [coding, review, remediation, recon]
cwe: [CWE-287, CWE-307, CWE-384, CWE-613, CWE-798]
tags: [asvs, sessions, tokens, mfa]
---
# Authentication and session baseline

## Users
- Central identity provider (OIDC) for staff and customers; no local password stores in individual services.
- MFA for all staff access and for admin functions; phishing-resistant (WebAuthn/passkeys) for privileged roles.
- Login throttling per account and per source (CWE-307); generic error messages that do not reveal whether an account exists.

## Service-to-service
- Workload identity (mTLS with short-lived certificates, or signed tokens from the platform) instead of static shared secrets.
- Static API keys only where nothing else works: stored hashed, scoped, expiring, rotatable without a deploy.
- No credentials in source code, images or command lines (CWE-798); load from a secret manager at runtime.

## Tokens
- Access tokens: short lifetime (minutes), audience-restricted, algorithm pinned on verification.
- Refresh tokens: rotation with reuse detection; revocable server-side.
- Never put tokens in URLs (they end up in logs and referrers).

## Sessions (web)
- Cookies: `Secure`, `HttpOnly`, `SameSite=Lax` or `Strict`, `__Host-` prefix where possible.
- New session ID on login and on privilege change (CWE-384); idle and absolute timeouts; server-side logout invalidates the session (CWE-613).

## Verification
Map tests to ASVS 5.0 (authentication, session management, and token chapters) during review; record the requirement IDs in findings.
