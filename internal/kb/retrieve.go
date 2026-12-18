// SPDX-License-Identifier: AGPL-3.0-or-later

package kb

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"
)

// Backend is what a store must provide for retrieval. Each method returns
// candidates already filtered by f and ordered best first.
type Backend interface {
	ByIdents(ctx context.Context, idents []string, f Filter, k int) ([]Hit, error)
	Lexical(ctx context.Context, terms []string, f Filter, k int) ([]Hit, error)
	Vector(ctx context.Context, v []float32, model string, f Filter, k int) ([]Hit, error)
}

// Embedder turns text into vectors. Optional: without one, retrieval is
// identifier + full-text only.
type Embedder interface {
	Embed(ctx context.Context, texts []string) ([][]float32, error)
	Model() string
}

// Retriever runs the hybrid pipeline:
//
//	query -> exact identifiers ─┐
//	      -> full-text (BM25)  ─┼─> weighted RRF -> group by doc -> token budget -> cards
//	      -> vector (optional) ─┘
//
// Hard metadata filters are applied inside every channel, so fusion never
// sees a document the caller is not allowed or did not ask for.
type Retriever struct {
	B        Backend
	E        Embedder // may be nil
	Log      *slog.Logger
	K        int     // candidates per channel
	RRFK     float64 // RRF constant
	WIdent   float64
	WLexical float64
	WVector  float64
	Now      func() time.Time
}

func NewRetriever(b Backend, e Embedder, log *slog.Logger) *Retriever {
	if log == nil {
		log = slog.Default()
	}
	return &Retriever{B: b, E: e, Log: log, K: 50, RRFK: 60, WIdent: 2, WLexical: 1, WVector: 1, Now: time.Now}
}

type Query struct {
	Text        string
	Filter      Filter
	TokenBudget int    // total tokens for the response payload
	MaxResults  int    // cards
	Detail      string // "cards" (default) or "snippets"
	Sort        string // "relevance" (default) or "priority" (P0 first, then severity, then newest)
}

// Card is the progressive-disclosure unit: enough to decide whether to fetch
// the full section with kb_get.
type Card struct {
	ID         string   `json:"id"`
	Section    int      `json:"section"`
	Kind       string   `json:"kind"`
	Title      string   `json:"title"`
	Heading    string   `json:"heading,omitempty"`
	Severity   string   `json:"severity,omitempty"`
	Priority   string   `json:"priority,omitempty"`
	KEV        bool     `json:"kev,omitempty"`
	Summary    string   `json:"summary"`
	Snippet    string   `json:"snippet,omitempty"`
	Matched    []string `json:"matched"`
	Sections   []int    `json:"other_sections,omitempty"`
	FullTokens int      `json:"full_tokens"`
	Source     string   `json:"source"`
	Untrusted  bool     `json:"untrusted,omitempty"`
	Stale      bool     `json:"stale,omitempty"`
	TLP        string   `json:"tlp,omitempty"`
	ChunkID    string   `json:"-"`
}

type Result struct {
	Cards     []Card   `json:"results"`
	Budget    int      `json:"token_budget"`
	Used      int      `json:"tokens_used"`
	Omitted   int      `json:"omitted"`
	Channels  []string `json:"channels"`
	Idents    []string `json:"identifiers,omitempty"`
	Hint      string   `json:"hint,omitempty"`
	LatencyMS int64    `json:"latency_ms"`
}

const (
	DefaultBudget = 1200
	MaxBudget     = 8000
	snippetMax    = 220
)

type fused struct {
	h       Hit
	score   float64
	matched map[string]bool
	others  map[int]bool
}

func (r *Retriever) Search(ctx context.Context, q Query) (*Result, error) {
	start := time.Now()
	if q.TokenBudget <= 0 {
		q.TokenBudget = DefaultBudget
	}
	if q.TokenBudget > MaxBudget {
		q.TokenBudget = MaxBudget
	}
	if q.MaxResults <= 0 || q.MaxResults > 25 {
		q.MaxResults = 8
	}
	idents := ExtractIdents(q.Text)
	terms := QueryTerms(q.Text)
	// package-like terms (contain / or .) are also tried as exact identifiers
	lookup := append([]string{}, idents...)
	for _, t := range terms {
		if strings.ContainsAny(t, "/.") || strings.Contains(t, "-") {
			lookup = append(lookup, NormIdent(t))
		}
	}

	res := &Result{Budget: q.TokenBudget, Idents: idents}
	byChunk := map[string]*fused{}
	addList := func(channel string, w float64, hits []Hit) {
		if len(hits) == 0 {
			return
		}
		res.Channels = append(res.Channels, channel)
		for rank, h := range hits {
			f := byChunk[h.ChunkID]
			if f == nil {
				f = &fused{h: h, matched: map[string]bool{}}
				byChunk[h.ChunkID] = f
			}
			f.score += w / (r.RRFK + float64(rank+1))
			f.matched[channel] = true
		}
	}

	if len(lookup) > 0 {
		hits, err := r.B.ByIdents(ctx, lookup, q.Filter, r.K)
		if err != nil {
			return nil, fmt.Errorf("ident channel: %w", err)
		}
		addList("ident", r.WIdent, hits)
	}
	if len(terms) > 0 {
		hits, err := r.B.Lexical(ctx, terms, q.Filter, r.K)
		if err != nil {
			return nil, fmt.Errorf("lexical channel: %w", err)
		}
		addList("lexical", r.WLexical, hits)
	}
	if r.E != nil && strings.TrimSpace(q.Text) != "" {
		vs, err := r.E.Embed(ctx, []string{q.Text})
		if err != nil || len(vs) == 0 {
			// degrade, never fail the query because the embedder is down
			r.Log.Warn("embedder unavailable, lexical only", "err", err)
		} else {
			hits, err := r.B.Vector(ctx, vs[0], r.E.Model(), q.Filter, r.K)
			if err != nil {
				return nil, fmt.Errorf("vector channel: %w", err)
			}
			addList("vector", r.WVector, hits)
		}
	}

	// group by document: best chunk represents the doc, siblings are listed
	byDoc := map[string]*fused{}
	for _, f := range byChunk {
		d := byDoc[f.h.DocID]
		if d == nil {
			cp := *f
			cp.others = map[int]bool{}
			byDoc[f.h.DocID] = &cp
			continue
		}
		if f.score > d.score {
			d.others[d.h.Ord] = true
			for k := range d.matched {
				f.matched[k] = true
			}
			d.h, d.matched = f.h, f.matched
			d.score = f.score
		} else {
			d.others[f.h.Ord] = true
			for k := range f.matched {
				d.matched[k] = true
			}
		}
	}
	ranked := make([]*fused, 0, len(byDoc))
	for _, f := range byDoc {
		ranked = append(ranked, f)
	}
	sort.SliceStable(ranked, func(i, j int) bool {
		a, b := ranked[i], ranked[j]
		if q.Sort == "priority" {
			pa, pb := prioRank(a.h.Priority), prioRank(b.h.Priority)
			if pa != pb {
				return pa < pb
			}
			if ra, rb := SeverityRank(a.h.Severity), SeverityRank(b.h.Severity); ra != rb {
				return ra > rb
			}
			if !a.h.UpdatedAt.Equal(b.h.UpdatedAt) {
				return a.h.UpdatedAt.After(b.h.UpdatedAt)
			}
		}
		if a.score != b.score {
			return a.score > b.score
		}
		if ra, rb := SeverityRank(a.h.Severity), SeverityRank(b.h.Severity); ra != rb {
			return ra > rb
		}
		if a.h.KEV != b.h.KEV {
			return a.h.KEV
		}
		return a.h.DocID < b.h.DocID
	})

	// pack into the token budget
	overhead := EstimateTokens(`{"results":[],"token_budget":0,"tokens_used":0,"omitted":0,"channels":["ident","lexical","vector"],"latency_ms":0}`) + 10*len(idents)
	used := overhead
	now := r.Now()
	for _, f := range ranked {
		if len(res.Cards) >= q.MaxResults {
			res.Omitted++
			continue
		}
		c := r.card(f, now)
		cost := cardTokens(c)
		if q.Detail == "snippets" && used+cost < q.TokenBudget {
			room := q.TokenBudget - used - cost
			if room > snippetMax {
				room = snippetMax
			}
			if room > 30 {
				c.Snippet, _ = Truncate(f.h.Body, room)
				cost = cardTokens(c)
			}
		}
		if used+cost > q.TokenBudget {
			res.Omitted++
			continue
		}
		used += cost
		res.Cards = append(res.Cards, c)
	}
	res.Used = used
	if res.Omitted > 0 {
		res.Hint = fmt.Sprintf("%d more matches omitted; narrow the filters or raise token_budget (max %d)", res.Omitted, MaxBudget)
	}
	if len(res.Cards) == 0 {
		res.Hint = "no match; try fewer filters, other terms, or kb_facets for the filter vocabulary"
	}
	res.LatencyMS = time.Since(start).Milliseconds()
	return res, nil
}

func (r *Retriever) card(f *fused, now time.Time) Card {
	h := f.h
	c := Card{
		ID: h.DocID, Section: h.Ord, Kind: h.Kind, Title: h.Title, Heading: h.Heading,
		Severity: h.Severity, Priority: h.Priority, KEV: h.KEV, Summary: h.Summary,
		FullTokens: h.Tokens, Source: h.Source, Untrusted: h.Untrusted, ChunkID: h.ChunkID,
		Stale: !h.ReviewBy.IsZero() && h.ReviewBy.Before(now),
	}
	if h.TLP != "" && h.TLP != "clear" {
		c.TLP = h.TLP
	}
	for _, ch := range []string{"ident", "lexical", "vector"} {
		if f.matched[ch] {
			c.Matched = append(c.Matched, ch)
		}
	}
	for o := range f.others {
		c.Sections = append(c.Sections, o)
	}
	sort.Ints(c.Sections)
	if len(c.Sections) > 6 {
		c.Sections = c.Sections[:6]
	}
	return c
}

func cardTokens(c Card) int {
	b, _ := json.Marshal(c)
	return EstimateTokens(string(b))
}

// prioRank orders P0..P4; docs without a priority sort last.
func prioRank(p string) int {
	if len(p) == 2 && p[0] == 'P' && p[1] >= '0' && p[1] <= '4' {
		return int(p[1] - '0')
	}
	return 9
}
