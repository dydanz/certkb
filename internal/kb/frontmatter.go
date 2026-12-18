// SPDX-License-Identifier: AGPL-3.0-or-later

package kb

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// FrontMatter is the subset of templates/frontmatter.schema.json the server
// reads, plus the retrieval facets added for the MCP server.
type FrontMatter struct {
	ID            string   `yaml:"id"`
	Type          string   `yaml:"type"`
	Title         string   `yaml:"title"`
	Summary       string   `yaml:"summary"`
	Source        string   `yaml:"source"`
	SourceID      string   `yaml:"source_id"`
	SourceVersion string   `yaml:"source_version"`
	SourceURL     string   `yaml:"source_url"`
	License       string   `yaml:"license"`
	RetrievedAt   string   `yaml:"retrieved_at"`
	ReviewBy      string   `yaml:"review_by"`
	Severity      string   `yaml:"severity"`
	TLP           string   `yaml:"tlp"`
	Languages     []string `yaml:"languages"`
	OS            []string `yaml:"os"`
	Platforms     []string `yaml:"platforms"`
	Domains       []string `yaml:"domains"`
	Phases        []string `yaml:"phases"`
	Frameworks    []string `yaml:"frameworks"`
	Ecosystems    []string `yaml:"ecosystems"`
	Packages      []string `yaml:"packages"`
	CWE           []string `yaml:"cwe"`
	Attack        []string `yaml:"attack"`
	Tags          []string `yaml:"tags"`
}

// typeToKind maps the blueprint's record types onto retrieval kinds.
var typeToKind = map[string]string{
	"hardening-rule": KindHardening,
	"control":        KindStandard,
	"policy":         KindStandard,
	"methodology":    KindStandard,
	"standard":       KindStandard,
	"test-case":      KindVACheck,
	"va-check":       KindVACheck,
	"technique":      KindVACheck,
	"playbook":       KindPlaybook,
	"runbook":        KindPlaybook,
	"coding-rule":    KindCodingRule,
	"advisory":       KindCVE,
}

// ParseMarkdown turns a Markdown file with YAML frontmatter into a Doc and its
// chunks. Secrets are redacted; the count is returned so the CLI can warn.
func ParseMarkdown(raw []byte) (*Doc, []Chunk, int, error) {
	raw = bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	if !bytes.HasPrefix(raw, []byte("---\n")) {
		return nil, nil, 0, errors.New("missing YAML frontmatter")
	}
	end := bytes.Index(raw[4:], []byte("\n---"))
	if end < 0 {
		return nil, nil, 0, errors.New("unterminated frontmatter")
	}
	var fm FrontMatter
	if err := yaml.Unmarshal(raw[4:4+end], &fm); err != nil {
		return nil, nil, 0, fmt.Errorf("frontmatter: %w", err)
	}
	body := string(raw[4+end+4:])
	if i := strings.IndexByte(body, '\n'); i >= 0 {
		body = body[i+1:]
	} else {
		body = ""
	}
	kind, ok := typeToKind[fm.Type]
	if !ok {
		return nil, nil, 0, fmt.Errorf("type %q has no retrieval kind (finding records are not served)", fm.Type)
	}
	if fm.ID == "" || fm.Title == "" || fm.Summary == "" {
		return nil, nil, 0, errors.New("id, title and summary are required")
	}
	tlp := strings.ToLower(fm.TLP)
	if tlp == "" {
		tlp = "clear"
	}
	if _, ok := TLPRank(tlp); !ok {
		return nil, nil, 0, fmt.Errorf("tlp %q invalid (clear|green|amber|amber+strict|red)", fm.TLP)
	}
	if fm.Severity != "" && SeverityRank(fm.Severity) == 0 {
		return nil, nil, 0, fmt.Errorf("severity %q invalid", fm.Severity)
	}
	body, nRed := RedactSecrets(body)
	d := &Doc{
		ID: fm.ID, Kind: kind, Title: fm.Title, Summary: fm.Summary, Source: fm.Source,
		SourceURL: fm.SourceURL, SourceVer: fm.SourceVersion, License: fm.License,
		Severity: strings.ToLower(fm.Severity), TLP: tlp, Facets: map[string][]string{},
	}
	if t, err := time.Parse("2006-01-02", fm.RetrievedAt); err == nil {
		d.UpdatedAt = t
	}
	if fm.ReviewBy != "" {
		t, err := time.Parse("2006-01-02", fm.ReviewBy)
		if err != nil {
			return nil, nil, 0, fmt.Errorf("review_by: %w", err)
		}
		d.ReviewBy = t
	}
	os := append(append([]string{}, fm.OS...), platformsToOS(fm.Platforms)...)
	for k, v := range map[string][]string{
		FacetLanguage: fm.Languages, FacetOS: os, FacetDomain: fm.Domains, FacetPhase: fm.Phases,
		FacetFramework: fm.Frameworks, FacetEcosystem: fm.Ecosystems, FacetPackage: fm.Packages,
		FacetCWE: fm.CWE, FacetAttack: fm.Attack,
	} {
		d.Facets[k] = dedupe(v)
	}
	d.Idents = dedupe(append(append(append([]string{}, fm.CWE...), fm.Attack...), fm.Packages...))
	for i, x := range d.Idents {
		d.Idents[i] = NormIdent(x)
	}
	if fm.SourceID != "" {
		d.Idents = append(d.Idents, NormIdent(fm.SourceID))
	}
	sum := sha256.Sum256(raw)
	d.ContentHash = "sha256:" + hex.EncodeToString(sum[:])
	// chunk 0 opens with the summary so a lexical hit on the summary lands on
	// the doc's first section
	chunks := ChunkMarkdown(d.ID, body)
	if len(chunks) == 0 {
		return nil, nil, 0, errors.New("empty body")
	}
	return d, chunks, nRed, nil
}

func platformsToOS(p []string) []string {
	var out []string
	for _, x := range p {
		x = strings.ToLower(x)
		switch {
		case strings.Contains(x, "linux") || strings.HasPrefix(x, "rhel") || strings.HasPrefix(x, "ubuntu") || strings.HasPrefix(x, "debian"):
			out = append(out, "linux")
		case strings.Contains(x, "windows"):
			out = append(out, "windows")
		case strings.Contains(x, "k8s") || strings.Contains(x, "kubernetes"):
			out = append(out, "kubernetes")
		}
	}
	return out
}

func dedupe(v []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range v {
		x = NormFacet(x)
		if x != "" && !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}
