---
id: go:file-paths
type: coding-rule
title: "Go file access: path traversal and archive extraction"
summary: Confine user-influenced file access with os.Root (Go 1.24+) or filepath.IsLocal checks; validate every archive entry name.
source: internal
source_url: https://go.dev/blog/osroot
source_version: "2026.12"
license: internal
retrieved_at: 2026-12-18
review_by: 2027-06-18
tlp: clear
severity: high
languages: [go]
os: [linux, container]
domains: [web, injection]
phases: [coding, review, remediation]
cwe: [CWE-22, CWE-23, CWE-59]
tags: [path-traversal, zip-slip, os-root, gosec-G304, gosec-G305]
---
# Go file access: path traversal and archive extraction

## Rule
A path built from input (`filepath.Join(base, name)`) can escape `base` with `../` or an absolute `name`, and symlinks inside `base` can point elsewhere. `filepath.Clean` alone does not confine a path.

## Do (Go 1.24+): os.Root
`os.Root` refuses any path that resolves outside the root, including through symlinks.
```go
root, err := os.OpenRoot("/srv/uploads")
if err != nil { return err }
defer root.Close()
f, err := root.Open(name) // error if name escapes /srv/uploads
```

## Do (older Go): reject non-local names
```go
if !filepath.IsLocal(name) { // Go 1.20+: false for "..", absolute paths, empty, and reserved names on Windows
	return errBadPath
}
p := filepath.Join(base, name)
```
`IsLocal` checks the string only; symlinks under `base` still need `os.Root` or a no-symlink policy for that directory.

## Archives (zip slip, CWE-22)
Every entry name in a zip or tar is attacker-controlled.
```go
for _, f := range zr.File {
	if !filepath.IsLocal(f.Name) { return fmt.Errorf("unsafe entry %q", f.Name) }
	// also cap total uncompressed size and entry count (decompression bombs)
}
```
Since Go 1.20, `archive/zip` and `archive/tar` readers return `ErrInsecurePath` for such names when `GODEBUG=zipinsecurepath=0` / `tarinsecurepath=0` is set; do not rely on the default.

## Serving files
- `http.FileServer(http.Dir(dir))` rejects `..` segments, but serves symlinks and dotfiles inside `dir`. Serve a dedicated directory with no secrets, or use `http.FileServerFS(os.DirFS(dir))` over a vetted tree.

## Check
`gosec ./...` (G304 file path from variable, G305 zip traversal) and grep for `filepath.Join(` with request data.
