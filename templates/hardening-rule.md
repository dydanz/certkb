---
id: cac-rhel9-sshd_disable_root_login
type: hardening-rule
title: "Disable SSH root login"
summary: "Set PermitRootLogin no in sshd configuration."
source: CAC
source_id: sshd_disable_root_login
source_version: "ComplianceAsCode v0.1.83"
source_url: https://github.com/ComplianceAsCode/content
license: BSD-3-Clause
retrieved_at: 2026-12-18
content_hash: sha256:REPLACE_ME
asset_types: [linux-server]
platforms: [rhel9]
severity: medium
profile: [stig, cis-l1-server]
automated: true
remediation_kind: config
controls: {nist_800_53: [ac-6(2), ac-17(a), cm-6(a)], cci: [], cis: [], asvs: []}
attack: [T1078.003, T1110]
tags: [ssh, authentication]
---

## Rationale
Direct root login removes accountability and widens brute-force exposure.

## Check
```bash
sshd -T | grep -i '^permitrootlogin'
```
Expected: `permitrootlogin no`

## Fix
```bash
printf 'PermitRootLogin no\n' > /etc/ssh/sshd_config.d/01-permitrootlogin.conf
systemctl reload sshd
```

## References
- NIST SP 800-53 AC-6(2), AC-17
- ComplianceAsCode rule `sshd_disable_root_login`
