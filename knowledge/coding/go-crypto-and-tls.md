---
id: go:tls-config
type: coding-rule
title: "Go crypto rules: TLS config, randomness, password hashing, comparisons"
summary: Keep certificate verification on, TLS 1.2 minimum, crypto/rand for secrets, argon2id or bcrypt for passwords, constant-time compares.
source: internal
source_url: https://pkg.go.dev/crypto/tls
source_version: "2026.12"
license: internal
retrieved_at: 2026-12-18
review_by: 2027-06-18
tlp: clear
severity: high
languages: [go]
frameworks: [net/http, grpc]
domains: [crypto, auth, network]
phases: [coding, review, remediation]
cwe: [CWE-295, CWE-327, CWE-338, CWE-916, CWE-208]
tags: [tls, crypto-rand, argon2, bcrypt, gosec-G402, gosec-G404]
---
# Go crypto rules

## TLS clients and servers (CWE-295, CWE-327)
- Never set `InsecureSkipVerify: true` outside tests (gosec G402). For a private CA, add the CA instead:
```go
pool := x509.NewCertPool()
pool.AppendCertsFromPEM(caPEM)
cfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
```
- `MinVersion: tls.VersionTLS12` (or 1.3 where all clients support it). Do not set `CipherSuites` unless a policy requires it; Go's defaults are maintained with each release.
- mTLS servers: `ClientAuth: tls.RequireAndVerifyClientCert` with `ClientCAs` set.
- gRPC: `credentials.NewTLS(cfg)`; `insecure.NewCredentials()` only on loopback or inside a mesh that provides mTLS.

## Randomness (CWE-338)
- Tokens, keys, nonces, session IDs: `crypto/rand`. `math/rand` and `math/rand/v2` are predictable for this purpose (gosec G404).
```go
b := make([]byte, 32)
if _, err := rand.Read(b); err != nil { return err } // crypto/rand
token := base64.RawURLEncoding.EncodeToString(b)
```
- Go 1.24+: `rand.Text()` from `crypto/rand` returns a random base32 string suitable for tokens.

## Passwords (CWE-916)
- Use `golang.org/x/crypto/argon2` (`argon2.IDKey`, with a per-password random salt and tuned memory/time) or `golang.org/x/crypto/bcrypt` (`bcrypt.GenerateFromPassword(pw, 12)` or higher).
- Never store passwords with SHA-256/MD5, salted or not.

## Comparisons (CWE-208)
- Compare secrets, MACs and tokens with `subtle.ConstantTimeCompare` or `hmac.Equal`, never `==` or `bytes.Equal`.
- Store API tokens as SHA-256 hashes and compare hashes; a database leak then does not leak usable tokens.

## Algorithms
- Symmetric: AES-GCM (`crypto/cipher`) with a unique nonce per key, or `golang.org/x/crypto/chacha20poly1305`.
- Signatures: Ed25519 or ECDSA P-256. JWT: pin the algorithm on verification; reject `none`.
- Avoid in new code: DES/3DES, RC4, MD5 or SHA-1 for security, RSA PKCS#1 v1.5 encryption, ECB mode.
