---
id: pb:linux-host-evidence
type: playbook
title: Linux host evidence collection (live response)
summary: Order-of-volatility evidence capture on a suspected-compromised Linux host, with hashing and chain-of-custody notes.
source: internal
source_url: https://csrc.nist.gov/pubs/sp/800/86/final
source_version: "2026.12"
license: internal
retrieved_at: 2026-12-18
review_by: 2027-06-18
tlp: clear
os: [linux]
domains: [forensic]
phases: [triage, containment]
attack: [T1059.004, T1053.003, T1098.004, T1543.002]
tags: [live-response, volatility, chain-of-custody]
---
# Linux host evidence collection (live response)

## Before you touch the host
- Open a case ID and use it as `incident_id` in every KB query and in the evidence folder name.
- Get written authorization naming the host(s) and the collection scope.
- Prefer collecting **before** containment changes state (reboot, kill, network cut), unless the attacker is actively destroying data or spreading. Record the decision and the time.
- Write output to external or network storage you control, never to the suspect disk. Use trusted static binaries (mounted read-only) when possible: the host's `ps`, `ss` and `ls` may be trojaned.
- Record UTC time and clock offset first: `date -u; timedatectl 2>/dev/null; chronyc tracking 2>/dev/null`.

## Order of volatility
1. Memory: capture RAM with a kernel-compatible tool (for example AVML or LiME) to external storage. Note kernel version: `uname -a`.
2. Running state:
```bash
OUT=/mnt/evidence/$CASE/$(hostname)-$(date -u +%Y%m%dT%H%M%SZ); mkdir -p "$OUT"
ps -eo pid,ppid,user,lstart,etimes,cmd --forest > "$OUT/ps.txt"
ss -tanpu > "$OUT/sockets.txt"
ip -s addr > "$OUT/ip-addr.txt"; ip route > "$OUT/ip-route.txt"; ip neigh > "$OUT/arp.txt"
lsmod > "$OUT/lsmod.txt"
who -a > "$OUT/who.txt"; last -Fxw > "$OUT/last.txt" 2>/dev/null
ls -la /proc/*/exe 2>/dev/null | grep -E '\(deleted\)' > "$OUT/deleted-exe.txt"
for p in /proc/[0-9]*; do echo "$(basename $p) $(tr '\0' ' ' < $p/cmdline 2>/dev/null)"; done > "$OUT/cmdline.txt"
```
3. A running binary that was deleted from disk can still be copied: `cp /proc/<pid>/exe "$OUT/pid-<pid>.bin"`.
4. Persistence and configuration (see next section).
5. Logs and disk image last.

## Persistence locations to collect
- Cron and timers: `/etc/crontab /etc/cron.* /var/spool/cron/ ; systemctl list-timers --all`
- Services: `systemctl list-unit-files --state=enabled`, unit files in `/etc/systemd/system/` and `~/.config/systemd/user/` newer than the baseline.
- SSH: every `authorized_keys` file (`/root/.ssh`, `/home/*/.ssh`), `/etc/ssh/sshd_config` and its `Include` files.
- Shell init: `/etc/profile.d/`, `~/.bashrc`, `~/.profile`, `/etc/ld.so.preload` (should normally be absent).
- Accounts: `/etc/passwd`, `/etc/shadow` (hash it, do not copy it to a ticket), `/etc/sudoers` and `/etc/sudoers.d/`.
- Recently changed executables: `find / -xdev -type f -perm -u+x -newermt "<incident start - 7d>" 2>/dev/null`.

## Logs
- `journalctl --since "<start>" --until "<end>" -o short-iso-precise > "$OUT/journal.txt"`
- `/var/log/auth.log` or `/var/log/secure`, `/var/log/audit/audit.log` (auditd), web server and application logs.
- For a Go service: its stdout/stderr in the journal (`journalctl -u <unit>`), panic traces and any request logs; note the binary's build info: `go version -m /path/to/binary`.

## Integrity and chain of custody
- Hash every artifact as you write it: `sha256sum "$OUT"/* > "$OUT/SHA256SUMS"`; hash the SHA256SUMS file and put that hash in the case notes.
- Notes per artifact: who collected it, when (UTC), from which host, with which command or tool and version, where it is stored now.
- Transfer: keep originals read-only; analyze copies. Record every handover in the case log.
- Do not paste raw evidence (IPs of victims, usernames, tokens) into chat or KB queries; the KB audit log redacts them, but other systems may not.
