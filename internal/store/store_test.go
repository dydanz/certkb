// SPDX-License-Identifier: AGPL-3.0-or-later

package store

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dydanz/sec-agent/internal/kb"
)

// Run against PostgreSQL too: CERTKB_TEST_PG=postgres://... go test ./internal/store
func backends(t *testing.T) map[string]Store {
	t.Helper()
	out := map[string]Store{}
	p := filepath.Join(t.TempDir(), "kb.db")
	s, err := Open("sqlite:"+p, false)
	if err != nil {
		t.Fatal(err)
	}
	out["sqlite"] = s
	if dsn := os.Getenv("CERTKB_TEST_PG"); dsn != "" {
		pg, err := Open(dsn, false)
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		if err := pg.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
		ids, _ := pg.ListIDs(ctx)
		pg.Delete(ctx, ids...)
		out["postgres"] = pg
	}
	return out
}

func item(id, kind, sev, tlp string, facets map[string][]string, idents []string, body string) Item {
	d := &kb.Doc{ID: id, Kind: kind, Title: "title " + id, Summary: "summary " + id, Source: "internal",
		Severity: sev, TLP: tlp, Facets: facets, Idents: idents, ContentHash: "sha256:" + id + body}
	return Item{Doc: d, Chunks: []kb.Chunk{{ID: id + "#0", DocID: id, Body: body, Tokens: kb.EstimateTokens(body)}}}
}

func seed(t *testing.T, s Store) {
	ctx := context.Background()
	if err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	items := []Item{
		item("pb:linux", kb.KindPlaybook, "", "clear", map[string][]string{"os": {"linux"}, "phase": {"triage"}}, nil, "collect journal logs and sockets on the linux host"),
		item("pb:win", kb.KindPlaybook, "", "clear", map[string][]string{"os": {"windows"}, "phase": {"triage"}}, nil, "collect event logs on the windows host"),
		item("pb:generic", kb.KindPlaybook, "", "clear", map[string][]string{"phase": {"triage"}}, nil, "collect logs from any host"),
		item("pb:red", kb.KindPlaybook, "", "red", map[string][]string{"phase": {"triage"}}, nil, "collect logs secret red playbook"),
		item("osv:GO-1", kb.KindCVE, "high", "clear", map[string][]string{"ecosystem": {"go"}}, []string{"CVE-2026-0001", "golang.org/x/net"}, "logs parsing flaw in golang.org/x/net"),
		item("cve:CVE-2026-0002", kb.KindCVE, "", "clear", nil, []string{"CVE-2026-0002"}, "unrated cve without ecosystem logs"),
	}
	c, err := s.UpsertMany(ctx, items)
	if err != nil || c.Added != len(items) {
		t.Fatalf("seed: %+v %v", c, err)
	}
	c, err = s.UpsertMany(ctx, items)
	if err != nil || c.Unchanged != len(items) {
		t.Fatalf("re-upsert must be a no-op: %+v %v", c, err)
	}
}

func ids(h []kb.Hit) map[string]bool {
	m := map[string]bool{}
	for _, x := range h {
		m[x.DocID] = true
	}
	return m
}

func TestFiltersAndClearance(t *testing.T) {
	ctx := context.Background()
	for name, s := range backends(t) {
		t.Run(name, func(t *testing.T) {
			defer s.Close()
			seed(t, s)
			// os=linux: linux + generic (no os facet) match, windows does not;
			// CVEs without an os facet do NOT match (unknown != generic)
			h, err := s.Lexical(ctx, []string{"logs"}, kb.Filter{MaxTLP: 2, Facets: map[string][]string{"os": {"linux"}}}, 50)
			if err != nil {
				t.Fatal(err)
			}
			got := ids(h)
			if !got["pb:linux"] || !got["pb:generic"] || got["pb:win"] || got["cve:CVE-2026-0002"] || got["osv:GO-1"] {
				t.Errorf("facet semantics wrong: %v", got)
			}
			// TLP: red doc hidden below clearance 4, visible at 4
			if ids(must(s.Lexical(ctx, []string{"logs"}, kb.Filter{MaxTLP: 2}, 50)))["pb:red"] {
				t.Error("red doc leaked to amber principal")
			}
			if !ids(must(s.Lexical(ctx, []string{"logs"}, kb.Filter{MaxTLP: 4}, 50)))["pb:red"] {
				t.Error("red doc missing for red principal")
			}
			if _, _, err := s.Get(ctx, "pb:red", 1); err != ErrNotFound {
				t.Errorf("Get above clearance must be not-found, got %v", err)
			}
			// min severity: unrated CVE excluded, playbooks unaffected
			got = ids(must(s.Lexical(ctx, []string{"logs"}, kb.Filter{MaxTLP: 2, MinSeverity: "high"}, 50)))
			if got["cve:CVE-2026-0002"] || !got["osv:GO-1"] || !got["pb:linux"] {
				t.Errorf("min_severity semantics wrong: %v", got)
			}
			// identifiers, case-insensitive
			got = ids(must(s.ByIdents(ctx, []string{"cve-2026-0001"}, kb.Filter{MaxTLP: 0}, 10)))
			if !got["osv:GO-1"] || len(got) != 1 {
				t.Errorf("ident lookup: %v", got)
			}
			docs, err := s.DocsByIdent(ctx, "golang.org/x/net", 0)
			if err != nil || len(docs) != 1 {
				t.Errorf("package ident: %v %v", len(docs), err)
			}
		})
	}
}

func TestVectorChannel(t *testing.T) {
	ctx := context.Background()
	for name, s := range backends(t) {
		t.Run(name, func(t *testing.T) {
			defer s.Close()
			seed(t, s)
			cs, err := s.ChunksMissingEmbedding(ctx, "m1", 100)
			if err != nil || len(cs) != 6 {
				t.Fatalf("missing: %d %v", len(cs), err)
			}
			var idsx []string
			var vecs [][]float32
			for i, c := range cs {
				v := make([]float32, 8)
				v[i] = 1
				idsx, vecs = append(idsx, c.ID), append(vecs, v)
			}
			if err := s.SetEmbeddings(ctx, "m1", idsx, vecs); err != nil {
				t.Fatal(err)
			}
			h, err := s.Vector(ctx, vecs[0], "m1", kb.Filter{MaxTLP: 4}, 3)
			if err != nil || len(h) == 0 || h[0].ChunkID != idsx[0] {
				t.Fatalf("nearest should be itself: %+v %v", h, err)
			}
			if h, _ := s.Vector(ctx, vecs[0], "other-model", kb.Filter{MaxTLP: 4}, 3); len(h) != 0 {
				t.Error("vectors from another model must not be compared")
			}
		})
	}
}

func TestReadOnly(t *testing.T) {
	p := filepath.Join(t.TempDir(), "kb.db")
	w, _ := Open("sqlite:"+p, false)
	seed(t, w)
	w.Close()
	r, err := Open("sqlite:"+p, true)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err := r.UpsertMany(context.Background(), nil); err == nil {
		t.Error("read-only store accepted a write")
	}
	if _, err := r.(*sqlStore).db.Exec(`DELETE FROM docs`); err == nil {
		t.Error("query_only/mode=ro must block raw writes too")
	}
}

func TestReadOnlyPostgres(t *testing.T) {
	dsn := os.Getenv("CERTKB_TEST_PG")
	if dsn == "" {
		t.Skip("CERTKB_TEST_PG not set")
	}
	r, err := Open(dsn, true)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	_, err = r.(*sqlStore).db.Exec(`DELETE FROM docs WHERE id = 'nope'`)
	if err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("read-only session accepted a write: %v", err)
	}
}

func must(h []kb.Hit, err error) []kb.Hit {
	if err != nil {
		panic(err)
	}
	return h
}
