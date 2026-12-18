---
id: hd:linux-sshd-baseline
type: hardening-rule
title: OpenSSH server baseline for Linux
summary: sshd settings for key-only auth, no root login, modern algorithms, limited forwarding, and how to verify the effective config.
source: internal
source_url: https://github.com/ComplianceAsCode/content
source_version: "2026.12"
license: internal
retrieved_at: 2026-12-18
review_by: 2027-06-18
tlp: clear
severity: high
asset_types: [linux-server]
platforms: [rhel9, ubuntu2404, debian12]
os: [linux]
domains: [auth, network]
phases: [remediation, review, recon]
controls:
  nist_800_53: [AC-17, IA-2, IA-5, SC-8]
cwe: [CWE-287, CWE-307]
attack: [T1021.004, T1110]
tags: [ssh, sshd]
---
# OpenSSH server baseline for Linux

## Settings
Put these in `/etc/ssh/sshd_config.d/10-baseline.conf` (both RHEL 9 and Ubuntu 24.04 include that directory; the first value read wins, so a low number takes precedence).
```text
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AuthenticationMethods publickey
MaxAuthTries 3
LoginGraceTime 30
ClientAliveInterval 300
ClientAliveCountMax 2
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding no
PermitTunnel no
PermitUserEnvironment no
LogLevel VERBOSE
```
- Restrict who may log in: `AllowGroups ssh-users` (create the group first).
- Bastion hosts that must forward: enable `AllowTcpForwarding local` there only.

## Verify the effective configuration
`sshd -T` prints the resolved settings after includes and `Match` blocks:
```bash
sshd -t && sshd -T | grep -Ei '^(permitrootlogin|passwordauthentication|kbdinteractiveauthentication|maxauthtries|x11forwarding|allowtcpforwarding|loglevel) '
```
Remote check of offered auth methods: `ssh -o PreferredAuthentications=none -o BatchMode=yes user@host` should list only `publickey`.

## Rollout safety
Keep an existing session open while reloading (`systemctl reload sshd` or `ssh`), and test a new login before closing it.

## Detection pairing
`LogLevel VERBOSE` logs the key fingerprint per login, which ties a session to a specific `authorized_keys` entry during an investigation.
