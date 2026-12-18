// SPDX-License-Identifier: AGPL-3.0-or-later

// Package ingest converts sources into store items: curated Markdown
// (playbooks, rules, checklists), OSV advisories and the pipeline's NVD/KEV/
// EPSS mirror. Every ingester is idempotent: the store skips unchanged hashes.
package ingest

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/dydanz/sec-agent/internal/kb"
	"github.com/dydanz/sec-agent/internal/store"
)

// Problem is a lint finding. Errors block ingestion of that file; warnings do not.
type Problem struct {
	Path  string
	Error bool
	Msg   string
}

func (p Problem) String() string {
	lvl := "warn"
	if p.Error {
		lvl = "error"
	}
	return fmt.Sprintf("%s: %s: %s", lvl, p.Path, p.Msg)
}

// Markdown walks roots for *.md files with frontmatter. index.md, README.md
// and files without frontmatter are skipped silently; type "finding" is
// refused because engagement findings never belong in the shared KB.
func Markdown(roots []string) ([]store.Item, []Problem, error) {
	var items []store.Item
	var probs []Problem
	seen := map[string]string{}
	for _, root := range roots {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if strings.HasPrefix(d.Name(), ".") && path != root {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".md") || d.Name() == "index.md" || d.Name() == "README.md" {
				return nil // index.md files are navigation for the static tier, not knowledge
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if !strings.HasPrefix(string(raw), "---\n") {
				return nil
			}
			doc, chunks, nRed, err := kb.ParseMarkdown(raw)
			if err != nil {
				probs = append(probs, Problem{path, true, err.Error()})
				return nil
			}
			if prev, dup := seen[doc.ID]; dup {
				probs = append(probs, Problem{path, true, "duplicate id " + doc.ID + " (also in " + prev + ")"})
				return nil
			}
			seen[doc.ID] = path
			if nRed > 0 {
				probs = append(probs, Problem{path, false, fmt.Sprintf("%d secret-like values redacted before indexing; fix the source file", nRed)})
			}
			probs = append(probs, lintFacets(path, doc)...)
			items = append(items, store.Item{Doc: doc, Chunks: chunks})
			return nil
		})
		if err != nil {
			return nil, probs, err
		}
	}
	return items, probs, nil
}

func lintFacets(path string, d *kb.Doc) []Problem {
	var out []Problem
	for k, allowed := range kb.Taxonomy {
		for _, v := range d.Facets[k] {
			if !slices.Contains(allowed, v) {
				out = append(out, Problem{path, false, fmt.Sprintf("%s %q not in taxonomy (kb/model.go); agents will not guess it", k, v)})
			}
		}
	}
	if d.Kind != kb.KindCVE && len(d.Facets[kb.FacetPhase]) == 0 {
		out = append(out, Problem{path, false, "no phases: doc matches every phase filter"})
	}
	if d.ReviewBy.IsZero() && (d.Kind == kb.KindPlaybook || d.Kind == kb.KindCodingRule) {
		out = append(out, Problem{path, false, "no review_by: doc never goes stale"})
	}
	return out
}
