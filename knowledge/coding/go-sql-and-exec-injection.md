---
id: go:injection
type: coding-rule
title: "Go injection safety: SQL placeholders, exec without a shell, templates"
summary: Bind SQL parameters, allowlist identifiers, call exec.Command without sh -c, and use html/template for HTML.
source: internal
source_url: https://go.dev/doc/database/sql-injection
source_version: "2026.12"
license: internal
retrieved_at: 2026-12-18
review_by: 2027-06-18
tlp: clear
severity: critical
languages: [go]
os: [linux, container]
domains: [injection, web]
phases: [coding, review, remediation]
cwe: [CWE-89, CWE-78, CWE-79, CWE-1336]
tags: [sql, os-exec, templates, gosec-G201, gosec-G204]
---
# Go injection safety

## SQL (CWE-89)
Do: placeholders, always. The driver sends values separately from the query text.
```go
row := db.QueryRowContext(ctx, "SELECT id, email FROM users WHERE email = $1", email) // pgx/lib/pq
row := db.QueryRowContext(ctx, "SELECT id, email FROM users WHERE email = ?", email)  // MySQL/SQLite
```
Don't: build SQL with `fmt.Sprintf` or `+` from input (gosec G201/G202).
```go
db.Query(fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", name)) // injectable
```
Identifiers (column, table, sort direction) cannot be parameters. Map input to a fixed allowlist:
```go
var sortCols = map[string]string{"created": "created_at", "name": "name"}
col, ok := sortCols[r.URL.Query().Get("sort")]
if !ok { col = "created_at" }
q := "SELECT id, name FROM items ORDER BY " + col // col is a constant from the map
```
ORMs: GORM's `Where("name = ?", v)` is safe; `Where(fmt.Sprintf(...))`, `Raw` and `Order(userInput)` with raw input are not.

## OS commands (CWE-78)
Do: `exec.CommandContext` with the program and separate arguments; no shell parses them.
```go
cmd := exec.CommandContext(ctx, "/usr/bin/convert", "--", inPath, outPath)
```
- Put `--` before user-controlled arguments so a value starting with `-` is not read as an option (argument injection).
- Use an absolute program path or a fixed name; never take the program name from input.

Don't: `exec.Command("sh", "-c", "convert "+name)` or `bash -c` with any input (gosec G204).

## Templates (CWE-79, CWE-1336)
- HTML output: `html/template` (context-aware escaping). `text/template` does not escape and must not render HTML.
- Never parse a template from user input (`template.New("").Parse(userString)`): that is server-side template injection.
- `template.HTML(x)` turns escaping off for `x`; allow it only for sanitized, trusted content.

## Check
`gosec ./...` (G201, G202, G204), `semgrep --config p/golang`, and review every `Sprintf` that feeds a `Query`, `Exec` or `exec.Command`.
