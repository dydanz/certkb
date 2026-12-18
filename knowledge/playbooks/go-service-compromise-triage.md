---
id: pb:go-service-triage
type: playbook
title: Triage of a suspected compromise of a Go service on Linux
summary: "First-hour checks for a Go HTTP/gRPC service: binary provenance, vulnerable dependencies, anomalous requests, child processes, egress."
source: internal
source_version: "2026.12"
license: internal
retrieved_at: 2026-12-18
review_by: 2027-06-18
tlp: clear
languages: [go]
os: [linux, container]
frameworks: [net/http, grpc]
domains: [forensic, cve, network]
phases: [triage]
attack: [T1190, T1059.004, T1105]
tags: [go, govulncheck, provenance]
---
# Triage of a suspected compromise of a Go service on Linux

## 1. Is the running binary the one you built?
- Hash the running binary: `sha256sum /proc/$(pidof <svc>)/exe` and compare with the build artifact or image digest from CI.
- Read the embedded build info: `go version -m /proc/<pid>/exe` shows the Go version, the module path, every dependency version and VCS revision. A mismatch with the release record means tampering or an unknown deployment.
- In containers: compare the image digest the pod runs (`kubectl get pod <p> -o jsonpath='{.status.containerStatuses[*].imageID}'`) with the signed release digest.

## 2. Is it running a known-vulnerable dependency or Go version?
- Binary mode works without source: `govulncheck -mode=binary /path/to/binary`. It reports vulnerabilities whose vulnerable symbols the binary contains.
- Check the standard library: an old Go toolchain ships old `net/http`, `crypto/tls` and `net` code; the Go version from step 1 is part of the answer.
- Query this KB: `cve_lookup {"ecosystem":"go","package":"<module>","version":"<v>"}` for each suspicious module, then `kb_get` the hits that are KEV or high.

## 3. Requests and errors around the start time
- Pull access logs and the service's own logs for the window. Look for: path traversal (`..%2f`), unusually large headers or bodies, HTTP/2 stream resets in bursts, requests to admin or debug endpoints (`/debug/pprof`, `/metrics`) from outside, template or SQL error strings.
- A panic stack trace that starts in a request handler shows the code path an attacker reached; keep the full trace as evidence.

## 4. Unexpected behavior of the process
- Child processes: a Go web service rarely spawns shells. `ps -o pid,ppid,cmd --ppid <pid>` and auditd `execve` records with the service UID as parent are high-signal.
- Files written by the service UID outside its data paths: `find / -xdev -user <svc-user> -newermt "<start>" -type f 2>/dev/null`.
- Outbound connections from the service: `ss -tnp | grep <pid>` compared with its known dependencies.
- If `/debug/pprof` is exposed, assume an attacker could read heap profiles (secrets in memory) and goroutine dumps.

## 5. Decide
- Evidence of code execution (child shells, new files, unknown egress): go to containment (pb:linux-network-containment) and full evidence collection (pb:linux-host-evidence).
- Vulnerable dependency but no sign of exploitation: patch on the priority SLA, and keep extra monitoring for the CVE's indicators.
