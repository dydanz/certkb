// SPDX-License-Identifier: AGPL-3.0-or-later

package store

import (
	"encoding/binary"
	"fmt"
	"math"
	"strconv"
	"strings"
)

type dialect interface {
	name() string
	migrations() []string
	rebind(q string) string
	// ftsInsert returns SQL + args to index one chunk.
	ftsInsert(c chunkRow) (string, []any)
	ftsDeleteDoc() string // one arg: doc_id; "" when the index lives on chunks
	// lexical returns the FROM fragment (must expose chunks as c), the match
	// predicate and the score; filters are appended by the caller.
	lexical(terms []string) lexSQL
	vectorSearch() bool // true when the database ranks vectors itself
	vecParam(v []float32) any
}

type lexSQL struct {
	from      string
	fromArgs  []any
	match     string
	matchArgs []any
	score     string // higher is better
}

type chunkRow struct {
	id, docID, title, heading, body string
}

// ---------------------------------------------------------------- SQLite

type sqliteDialect struct{}

func (sqliteDialect) name() string             { return "sqlite" }
func (sqliteDialect) rebind(q string) string   { return q }
func (sqliteDialect) vectorSearch() bool       { return false }
func (sqliteDialect) vecParam(v []float32) any { return encodeVec(v) }
func (sqliteDialect) ftsDeleteDoc() string {
	return `DELETE FROM chunks_fts WHERE chunk_id IN (SELECT id FROM chunks WHERE doc_id = ?)`
}
func (sqliteDialect) ftsInsert(c chunkRow) (string, []any) {
	return `INSERT INTO chunks_fts(chunk_id, title, heading, body) VALUES (?,?,?,?)`,
		[]any{c.id, c.title, c.heading, c.body}
}

func (sqliteDialect) lexical(terms []string) lexSQL {
	var q []string
	for _, t := range terms {
		q = append(q, `"`+strings.ReplaceAll(t, `"`, `""`)+`"`)
	}
	// bm25 weights: chunk_id 0, title 6, heading 3, body 1 (bm25: lower is better)
	return lexSQL{
		from:      `chunks_fts JOIN chunks c ON c.id = chunks_fts.chunk_id`,
		match:     `chunks_fts MATCH ?`,
		matchArgs: []any{strings.Join(q, " OR ")},
		score:     `-bm25(chunks_fts, 0.0, 6.0, 3.0, 1.0)`,
	}
}

func (sqliteDialect) migrations() []string {
	return []string{
		// v1
		`CREATE TABLE docs (
			id TEXT PRIMARY KEY,
			kind TEXT NOT NULL,
			title TEXT NOT NULL,
			summary TEXT NOT NULL,
			source TEXT NOT NULL DEFAULT '',
			source_url TEXT NOT NULL DEFAULT '',
			source_ver TEXT NOT NULL DEFAULT '',
			license TEXT NOT NULL DEFAULT '',
			severity TEXT,
			sev_rank INTEGER,
			priority TEXT NOT NULL DEFAULT '',
			kev INTEGER NOT NULL DEFAULT 0,
			tlp TEXT NOT NULL DEFAULT 'clear',
			tlp_rank INTEGER NOT NULL DEFAULT 0,
			untrusted INTEGER NOT NULL DEFAULT 0,
			content_hash TEXT NOT NULL,
			updated_at TEXT NOT NULL DEFAULT '',
			review_by TEXT NOT NULL DEFAULT '',
			ingested_at TEXT NOT NULL,
			meta TEXT NOT NULL DEFAULT '{}'
		);
		CREATE INDEX docs_kind ON docs(kind, sev_rank);
		CREATE INDEX docs_source ON docs(source);
		CREATE TABLE chunks (
			id TEXT PRIMARY KEY,
			doc_id TEXT NOT NULL REFERENCES docs(id) ON DELETE CASCADE,
			ord INTEGER NOT NULL,
			heading TEXT NOT NULL DEFAULT '',
			body TEXT NOT NULL,
			tokens INTEGER NOT NULL,
			embed_model TEXT,
			embedding BLOB
		);
		CREATE INDEX chunks_doc ON chunks(doc_id, ord);
		CREATE TABLE doc_facets (
			doc_id TEXT NOT NULL REFERENCES docs(id) ON DELETE CASCADE,
			key TEXT NOT NULL, value TEXT NOT NULL,
			PRIMARY KEY (doc_id, key, value)
		);
		CREATE INDEX doc_facets_kv ON doc_facets(key, value);
		CREATE TABLE doc_idents (
			ident TEXT NOT NULL,
			doc_id TEXT NOT NULL REFERENCES docs(id) ON DELETE CASCADE,
			PRIMARY KEY (ident, doc_id)
		);
		CREATE INDEX doc_idents_doc ON doc_idents(doc_id);
		CREATE TABLE affected (
			doc_id TEXT NOT NULL REFERENCES docs(id) ON DELETE CASCADE,
			ecosystem TEXT NOT NULL, package TEXT NOT NULL,
			introduced TEXT NOT NULL DEFAULT '', fixed TEXT NOT NULL DEFAULT '', last_affected TEXT NOT NULL DEFAULT ''
		);
		CREATE INDEX affected_pkg ON affected(ecosystem, package);
		CREATE INDEX affected_doc ON affected(doc_id);
		CREATE VIRTUAL TABLE chunks_fts USING fts5(chunk_id UNINDEXED, title, heading, body, tokenize = 'porter unicode61');`,
	}
}

// ---------------------------------------------------------------- PostgreSQL

type postgresDialect struct{}

func (postgresDialect) name() string       { return "postgres" }
func (postgresDialect) vectorSearch() bool { return true }
func (postgresDialect) vecParam(v []float32) any {
	var b strings.Builder
	b.WriteByte('[')
	for i, x := range v {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.FormatFloat(float64(x), 'g', -1, 32))
	}
	b.WriteByte(']')
	return b.String()
}

// rebind turns ? placeholders into $1..$n (no ? appears in our SQL literals).
func (postgresDialect) rebind(q string) string {
	var b strings.Builder
	n := 0
	for i := 0; i < len(q); i++ {
		if q[i] == '?' {
			n++
			b.WriteString("$" + strconv.Itoa(n))
			continue
		}
		b.WriteByte(q[i])
	}
	return b.String()
}

func (postgresDialect) ftsDeleteDoc() string { return "" } // tsv lives on chunks
func (postgresDialect) ftsInsert(c chunkRow) (string, []any) {
	return `UPDATE chunks SET tsv =
		setweight(to_tsvector('english', ?), 'A') ||
		setweight(to_tsvector('english', ?), 'B') ||
		setweight(to_tsvector('english', ?), 'C') WHERE id = ?`,
		[]any{c.title, c.heading, c.body, c.id}
}

func (postgresDialect) lexical(terms []string) lexSQL {
	var parts []string
	var args []any
	for _, t := range terms {
		fn := "plainto_tsquery"
		if strings.ContainsRune(t, ' ') {
			fn = "phraseto_tsquery"
		}
		parts = append(parts, fmt.Sprintf("%s('english', ?)", fn))
		args = append(args, t)
	}
	// weights D,C,B,A: body 0.1, -, heading 0.4, title 1.0; normalisation 1 = divide by 1+log(length)
	return lexSQL{
		from:     "chunks c CROSS JOIN (SELECT " + strings.Join(parts, " || ") + ") AS q(query)",
		fromArgs: args,
		match:    "c.tsv @@ q.query",
		score:    "ts_rank_cd('{0.1, 0.2, 0.4, 1.0}', c.tsv, q.query, 1)",
	}
}

func (postgresDialect) migrations() []string {
	return []string{
		// v1
		`CREATE EXTENSION IF NOT EXISTS vector;
		CREATE TABLE docs (
			id TEXT PRIMARY KEY,
			kind TEXT NOT NULL,
			title TEXT NOT NULL,
			summary TEXT NOT NULL,
			source TEXT NOT NULL DEFAULT '',
			source_url TEXT NOT NULL DEFAULT '',
			source_ver TEXT NOT NULL DEFAULT '',
			license TEXT NOT NULL DEFAULT '',
			severity TEXT,
			sev_rank INTEGER,
			priority TEXT NOT NULL DEFAULT '',
			kev INTEGER NOT NULL DEFAULT 0,
			tlp TEXT NOT NULL DEFAULT 'clear',
			tlp_rank INTEGER NOT NULL DEFAULT 0,
			untrusted INTEGER NOT NULL DEFAULT 0,
			content_hash TEXT NOT NULL,
			updated_at TEXT NOT NULL DEFAULT '',
			review_by TEXT NOT NULL DEFAULT '',
			ingested_at TEXT NOT NULL,
			meta JSONB NOT NULL DEFAULT '{}'
		);
		CREATE INDEX docs_kind ON docs(kind, sev_rank);
		CREATE INDEX docs_source ON docs(source);
		CREATE TABLE chunks (
			id TEXT PRIMARY KEY,
			doc_id TEXT NOT NULL REFERENCES docs(id) ON DELETE CASCADE,
			ord INTEGER NOT NULL,
			heading TEXT NOT NULL DEFAULT '',
			body TEXT NOT NULL,
			tokens INTEGER NOT NULL,
			tsv tsvector,
			embed_model TEXT,
			embedding vector
		);
		CREATE INDEX chunks_doc ON chunks(doc_id, ord);
		CREATE INDEX chunks_tsv ON chunks USING GIN (tsv);
		CREATE TABLE doc_facets (
			doc_id TEXT NOT NULL REFERENCES docs(id) ON DELETE CASCADE,
			key TEXT NOT NULL, value TEXT NOT NULL,
			PRIMARY KEY (doc_id, key, value)
		);
		CREATE INDEX doc_facets_kv ON doc_facets(key, value);
		CREATE TABLE doc_idents (
			ident TEXT NOT NULL,
			doc_id TEXT NOT NULL REFERENCES docs(id) ON DELETE CASCADE,
			PRIMARY KEY (ident, doc_id)
		);
		CREATE INDEX doc_idents_doc ON doc_idents(doc_id);
		CREATE TABLE affected (
			doc_id TEXT NOT NULL REFERENCES docs(id) ON DELETE CASCADE,
			ecosystem TEXT NOT NULL, package TEXT NOT NULL,
			introduced TEXT NOT NULL DEFAULT '', fixed TEXT NOT NULL DEFAULT '', last_affected TEXT NOT NULL DEFAULT ''
		);
		CREATE INDEX affected_pkg ON affected(ecosystem, package);
		CREATE INDEX affected_doc ON affected(doc_id);`,
	}
}

// ---------------------------------------------------------------- vectors

func encodeVec(v []float32) []byte {
	b := make([]byte, 4*len(v))
	for i, x := range v {
		binary.LittleEndian.PutUint32(b[4*i:], math.Float32bits(x))
	}
	return b
}

func decodeVec(b []byte) []float32 {
	v := make([]float32, len(b)/4)
	for i := range v {
		v[i] = math.Float32frombits(binary.LittleEndian.Uint32(b[4*i:]))
	}
	return v
}

func cosine(a, b []float32) float64 {
	if len(a) != len(b) || len(a) == 0 {
		return -2
	}
	var dot, na, nb float64
	for i := range a {
		x, y := float64(a[i]), float64(b[i])
		dot += x * y
		na += x * x
		nb += y * y
	}
	if na == 0 || nb == 0 {
		return -2
	}
	return dot / (math.Sqrt(na) * math.Sqrt(nb))
}
