---
id: hd:linux-network-sysctl
type: hardening-rule
title: Linux kernel network hardening (sysctl)
summary: sysctl settings against spoofing, redirects and source routing, plus kernel info-leak limits, with verification commands.
source: internal
source_url: https://github.com/ComplianceAsCode/content
source_version: "2026.12"
license: internal
retrieved_at: 2026-12-18
review_by: 2027-06-18
tlp: clear
severity: medium
asset_types: [linux-server]
platforms: [rhel9, ubuntu2404, debian12]
os: [linux]
domains: [network]
phases: [remediation, review]
controls:
  nist_800_53: [SC-5, SC-7, CM-6]
tags: [sysctl, kernel]
---
# Linux kernel network hardening (sysctl)

## Settings
`/etc/sysctl.d/60-net-hardening.conf`:
```text
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_harden = 2
```
Apply with `sysctl --system`.

## Exceptions
- Routers, VPN gateways and Kubernetes nodes need `net.ipv4.ip_forward = 1`; CNI plugins may also need `rp_filter = 2` (loose) on some interfaces. Check the CNI documentation before applying strict mode on nodes.
- Hosts with asymmetric routing need `rp_filter = 2`.

## Verify
```bash
sysctl net.ipv4.conf.all.rp_filter net.ipv4.conf.all.accept_redirects net.ipv4.conf.all.send_redirects net.ipv4.tcp_syncookies kernel.kptr_restrict
```
Each value must match the file. A value that reverts after reboot means another file in `/etc/sysctl.d/` or `/usr/lib/sysctl.d/` sorts later and overrides it: `systemd-analyze cat-config sysctl.d` shows the order.
