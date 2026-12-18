---
id: go:http-server
type: coding-rule
title: "Go net/http server: timeouts, size limits, safe defaults"
summary: Never use http.ListenAndServe with defaults in production; set timeouts, body and header limits, and keep pprof off public listeners.
source: internal
source_url: https://pkg.go.dev/net/http#Server
source_version: "2026.12"
license: internal
retrieved_at: 2026-12-18
review_by: 2027-06-18
tlp: clear
severity: high
languages: [go]
frameworks: [net/http, gin, chi, echo]
os: [linux, container]
domains: [network, web]
phases: [coding, review, remediation]
cwe: [CWE-400, CWE-770, CWE-200]
tags: [slowloris, dos, gosec-G112, pprof]
---
# Go net/http server: timeouts, size limits, safe defaults

## Rule
`http.ListenAndServe(addr, h)` creates a server with no timeouts: one client can hold a connection open forever by sending headers slowly (Slowloris). Always build an `http.Server` with explicit limits. gosec reports the missing `ReadHeaderTimeout` as G112.

## Do
```go
srv := &http.Server{
	Addr:              ":8443",
	Handler:           mux,
	ReadHeaderTimeout: 5 * time.Second,  // slow headers
	ReadTimeout:       15 * time.Second, // whole request incl. body
	WriteTimeout:      30 * time.Second, // handler + response
	IdleTimeout:       120 * time.Second,
	MaxHeaderBytes:    64 << 10,         // default is 1 MiB
}
// limit each request body where it is read
func handler(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	...
}
```
- Streaming endpoints (SSE, long downloads) need a longer `WriteTimeout`; set per-request deadlines with `http.NewResponseController(w).SetWriteDeadline(...)` instead of removing the server-wide timeout.
- Outbound clients need limits too: `&http.Client{Timeout: 10 * time.Second}`; `http.DefaultClient` has none.

## Don't
```go
import _ "net/http/pprof"          // registers /debug/pprof on DefaultServeMux
http.ListenAndServe(":8080", nil)  // no timeouts, serves pprof publicly
```
- Importing `net/http/pprof` registers handlers on `http.DefaultServeMux`. Serve the app on its own `http.NewServeMux()` and expose pprof only on a localhost or admin listener.
- Do not return `err.Error()` from internal failures to clients; log it with a request ID and return a generic message (CWE-200).

## Check
- `gosec ./...` (G112, G114 for ListenAndServe without timeouts).
- `grep -rn 'ListenAndServe(' --include=*.go` and review each call.
- VA side: va:go-service-recon lists the pprof/expvar probes.
