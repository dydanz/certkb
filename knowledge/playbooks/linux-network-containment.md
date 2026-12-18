---
id: pb:linux-network-containment
type: playbook
title: Network containment for a compromised Linux host
summary: Isolate a Linux host while keeping a management path and evidence, using nftables or the cloud security group.
source: internal
source_version: "2026.12"
license: internal
retrieved_at: 2026-12-18
review_by: 2027-06-18
tlp: clear
os: [linux]
domains: [network, forensic]
phases: [containment]
attack: [T1071, T1041, T1021.004]
tags: [isolation, nftables, egress]
---
# Network containment for a compromised Linux host

## Decide the containment level
| Level | Use when | Action |
|---|---|---|
| Watch | Low confidence, attacker may notice changes | Extra logging and packet capture, no blocking |
| Egress block | Data theft or C2 suspected, service must stay up | Block outbound except known dependencies |
| Full isolation | Active spread, destructive activity, ransomware | Allow only the responder management path |

Record the level, the approver and the UTC time in the case log. Collect volatile evidence first when you can (see pb:linux-host-evidence).

## Prefer the layer outside the host
A compromised root user can undo host firewall rules. Apply containment at the cloud security group, VPC NACL, switch ACL or Kubernetes NetworkPolicy first, and treat host rules as a second layer.

## Host isolation with nftables
Run from a console or out-of-band session where possible. Replace the management CIDR before running; a typo locks you out.
```bash
MGMT=192.0.2.10/32   # responder jump host
nft add table inet ir_contain
nft add chain inet ir_contain in  '{ type filter hook input  priority -200; policy drop; }'
nft add chain inet ir_contain out '{ type filter hook output priority -200; policy drop; }'
nft add rule inet ir_contain in  iif lo accept
nft add rule inet ir_contain out oif lo accept
nft add rule inet ir_contain in  ip saddr $MGMT tcp dport 22 ct state new,established accept
nft add rule inet ir_contain out ip daddr $MGMT ct state established accept
nft add rule inet ir_contain out log prefix "ir_contain_out " limit rate 10/second drop
nft list table inet ir_contain > /mnt/evidence/$CASE/nft-contain.txt
```
- The logged drops show what the host tries to reach: those destinations are leads (C2, staging, exfiltration).
- Undo: `nft delete table inet ir_contain`.

## Egress-only block (service stays up)
Keep inbound service traffic and allow outbound only to listed dependencies (database, DNS resolver, internal APIs). Unexpected outbound DNS or HTTPS from a Go service binary is a strong signal; capture it with `tcpdump -i any -w /mnt/evidence/$CASE/egress.pcap 'not port 22'` for a bounded time.

## Credentials and sessions
- Revoke credentials reachable from the host: cloud instance role sessions, service account tokens, database passwords in env files, SSH keys in `authorized_keys`.
- Rotate from a clean system, not from the suspect host.
- Kill attacker sessions only after evidence capture: `loginctl terminate-session <id>` or `pkill -KILL -t pts/N`.

## Exit criteria
Containment holds until the root cause is known, persistence is removed (or the host is rebuilt from a known-good image) and the vulnerability is fixed. Rebuild is the default for a confirmed root compromise.
