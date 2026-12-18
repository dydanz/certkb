// SPDX-License-Identifier: AGPL-3.0-or-later

// Package kb holds the knowledge-base data model, taxonomy, chunking and the
// retrieval pipeline. It has no database or transport dependencies.
package kb

import (
	"encoding/json"
	"strings"
	"time"
)

// Kinds of document. Keep this list short: every kind needs a retrieval profile.
const (
	KindCVE        = "cve"         // one vulnerability record (NVD mirror or OSV)
	KindHardening  = "hardening"   // baseline / checklist rule
	KindStandard   = "standard"    // secure-by-design rule, policy, control text
	KindVACheck    = "va-check"    // safe verification / misconfiguration check
	KindPlaybook   = "playbook"    // IR / forensics playbook or runbook
	KindCodingRule = "coding-rule" // secure coding pattern / anti-pattern
)

var Kinds = []string{KindCVE, KindHardening, KindStandard, KindVACheck, KindPlaybook, KindCodingRule}

// Facet keys. Values are lower-case free text, but the CLI lints them against
// Taxonomy so the vocabulary stays small.
const (
	FacetLanguage  = "language"
	FacetOS        = "os"
	FacetDomain    = "domain"
	FacetPhase     = "phase"
	FacetEcosystem = "ecosystem"
	FacetFramework = "framework"
	FacetPackage   = "package"
	FacetCWE       = "cwe"
	FacetAttack    = "attack"
)

// Taxonomy is the controlled vocabulary for the facets agents filter on.
// package, cwe and attack are open-ended and not listed.
var Taxonomy = map[string][]string{
	FacetLanguage:  {"go", "python", "java", "javascript", "typescript", "rust", "c", "cpp", "csharp", "php", "ruby", "shell"},
	FacetOS:        {"linux", "windows", "macos", "container", "kubernetes"},
	FacetDomain:    {"network", "auth", "crypto", "forensic", "va", "cve", "injection", "memory", "supply-chain", "logging", "secrets", "web", "container", "cloud"},
	FacetPhase:     {"recon", "triage", "containment", "eradication", "remediation", "coding", "review"},
	FacetEcosystem: {"go", "pypi", "npm", "maven", "crates.io", "rubygems", "nuget", "packagist", "debian", "ubuntu", "alpine", "rhel"},
	FacetFramework: {"net/http", "gin", "echo", "chi", "grpc", "fiber", "django", "flask", "spring", "express", "react"},
}

// Severity ranks: 0 = rated but unknown. Docs without any severity store NULL.
var sevRank = map[string]int{"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}

func SeverityRank(s string) int { return sevRank[strings.ToLower(strings.TrimSpace(s))] }

// TLP 2.0 ranks. A principal cleared for amber sees clear, green and amber.
var tlpRank = map[string]int{"clear": 0, "green": 1, "amber": 2, "amber+strict": 3, "red": 4}

func TLPRank(s string) (int, bool) {
	r, ok := tlpRank[strings.ToLower(strings.TrimSpace(s))]
	return r, ok
}

// Doc is one knowledge record: a CVE, a rule, a playbook. ID is stable and
// namespaced ("cve:CVE-2026-1234", "osv:GO-2026-0001", "pb:linux-host-triage").
type Doc struct {
	ID          string
	Kind        string
	Title       string
	Summary     string // <= ~40 tokens, shown on cards
	Source      string // NVD, OSV, CISA-KEV, internal, OWASP-ASVS ...
	SourceURL   string
	SourceVer   string
	License     string
	Severity    string // critical|high|medium|low|info|"" (none)
	Priority    string // P0..P4 for CVEs, from the deterministic policy
	KEV         bool
	TLP         string // clear|green|amber|amber+strict|red
	Untrusted   bool   // body came from a third party feed (CVE text etc.)
	ContentHash string
	UpdatedAt   time.Time // upstream modification time
	ReviewBy    time.Time // zero = no TTL
	Facets      map[string][]string
	Idents      []string        // exact identifiers: CVE, GHSA, GO-, CWE, package names
	Meta        json.RawMessage // kind-specific compact data (cvss, epss, ssvc, fixed versions)
	Affected    []Affected      // package ranges (OSV); empty for others
}

// Affected is one package range from OSV (SEMVER or ECOSYSTEM type).
type Affected struct {
	Ecosystem    string `json:"ecosystem"`
	Package      string `json:"package"`
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
}

// Chunk is a retrievable slice of a Doc, sized by the chunking rules.
type Chunk struct {
	ID      string // doc_id#ord
	DocID   string
	Ord     int
	Heading string
	Body    string
	Tokens  int
	Embed   []float32 // optional
}

// Filter is the structured context an agent sends. Empty fields do not filter.
type Filter struct {
	Kinds       []string            `json:"kinds,omitempty"`
	Facets      map[string][]string `json:"facets,omitempty"`
	MinSeverity string              `json:"min_severity,omitempty"`
	KEVOnly     bool                `json:"kev_only,omitempty"`
	MaxTLP      int                 `json:"-"` // set from the caller's clearance, never from input
}

// Hit is one candidate from a store, already joined with its doc.
type Hit struct {
	ChunkID   string
	DocID     string
	Ord       int
	Heading   string
	Body      string
	Tokens    int
	Kind      string
	Title     string
	Summary   string
	Severity  string
	Priority  string
	KEV       bool
	TLP       string
	Untrusted bool
	Source    string
	UpdatedAt time.Time
	ReviewBy  time.Time
	Score     float64 // backend-specific; only the order matters
}

// EstimateTokens is a cheap, model-agnostic estimate (~4 chars per token for
// English and code). It errs high on purpose so budgets are not exceeded.
func EstimateTokens(s string) int {
	n := len(s)
	if n == 0 {
		return 0
	}
	return n/4 + 1
}

// NormFacet lower-cases and trims a facet value.
func NormFacet(v string) string { return strings.ToLower(strings.TrimSpace(v)) }
