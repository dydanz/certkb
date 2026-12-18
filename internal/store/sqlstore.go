// SPDX-License-Identifier: AGPL-3.0-or-later

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/dydanz/certkb/internal/kb"
)

type sqlStore struct {
	db       *sql.DB
	d        dialect
	readOnly bool
}

func (s *sqlStore) q(query string) string { return s.d.rebind(query) }

func (s *sqlStore) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }
func (s *sqlStore) Close() error                   { return s.db.Close() }

// ---------------------------------------------------------------- migrations

// Migrate applies pending migrations in order, each in its own transaction.
// Migrations are append-only: never edit a released one, add a new entry.
func (s *sqlStore) Migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		return err
	}
	var cur int
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version),0) FROM schema_migrations`).Scan(&cur); err != nil {
		return err
	}
	for i, m := range s.d.migrations() {
		v := i + 1
		if v <= cur {
			continue
		}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		for _, stmt := range splitSQL(m) {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				tx.Rollback()
				return fmt.Errorf("migration %d: %w", v, err)
			}
		}
		if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO schema_migrations(version, applied_at) VALUES (?, ?)`), v, nowISO()); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

func splitSQL(m string) []string {
	var out []string
	for _, p := range strings.Split(m, ";") {
		if strings.TrimSpace(p) != "" {
			out = append(out, p)
		}
	}
	return out
}

func nowISO() string { return time.Now().UTC().Format(time.RFC3339) }

func isoOrEmpty(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// ---------------------------------------------------------------- writes

// UpsertMany is idempotent: a doc whose content_hash is unchanged is skipped,
// a changed doc is replaced (chunks, facets, identifiers, ranges) atomically.
func (s *sqlStore) UpsertMany(ctx context.Context, items []Item) (Counts, error) {
	var c Counts
	if s.readOnly {
		return c, errors.New("store opened read-only")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return c, err
	}
	defer tx.Rollback()
	for _, it := range items {
		d := it.Doc
		var old string
		err := tx.QueryRowContext(ctx, s.q(`SELECT content_hash FROM docs WHERE id = ?`), d.ID).Scan(&old)
		switch {
		case err == nil && old == d.ContentHash:
			c.Unchanged++
			continue
		case err == nil:
			c.Updated++
			if err := s.deleteTx(ctx, tx, d.ID); err != nil {
				return c, err
			}
		case errors.Is(err, sql.ErrNoRows):
			c.Added++
		default:
			return c, err
		}
		if err := s.insertTx(ctx, tx, it); err != nil {
			return c, fmt.Errorf("%s: %w", d.ID, err)
		}
	}
	return c, tx.Commit()
}

func (s *sqlStore) insertTx(ctx context.Context, tx *sql.Tx, it Item) error {
	d := it.Doc
	var sev any
	var sevRank any
	if d.Severity != "" {
		sev, sevRank = d.Severity, kb.SeverityRank(d.Severity)
	} else if d.Kind == kb.KindCVE {
		sevRank = 0 // rated kind without rating: excluded by min_severity
	}
	tlp := d.TLP
	if tlp == "" {
		tlp = "clear"
	}
	tr, ok := kb.TLPRank(tlp)
	if !ok {
		return fmt.Errorf("bad tlp %q", tlp)
	}
	meta := string(d.Meta)
	if meta == "" {
		meta = "{}"
	}
	_, err := tx.ExecContext(ctx, s.q(`INSERT INTO docs (id, kind, title, summary, source, source_url, source_ver, license,
		severity, sev_rank, priority, kev, tlp, tlp_rank, untrusted, content_hash, updated_at, review_by, ingested_at, meta)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`),
		d.ID, d.Kind, d.Title, d.Summary, d.Source, d.SourceURL, d.SourceVer, d.License,
		sev, sevRank, d.Priority, b2i(d.KEV), tlp, tr, b2i(d.Untrusted), d.ContentHash,
		isoOrEmpty(d.UpdatedAt), isoOrEmpty(d.ReviewBy), nowISO(), meta)
	if err != nil {
		return err
	}
	for _, ch := range it.Chunks {
		if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO chunks (id, doc_id, ord, heading, body, tokens) VALUES (?,?,?,?,?,?)`),
			ch.ID, d.ID, ch.Ord, ch.Heading, ch.Body, ch.Tokens); err != nil {
			return err
		}
		// title is indexed only on the first chunk so long docs do not
		// outrank focused ones on title words
		title := ""
		if ch.Ord == 0 {
			title = d.Title + " " + d.Summary
		}
		q, args := s.d.ftsInsert(chunkRow{id: ch.ID, docID: d.ID, title: title, heading: ch.Heading, body: ch.Body})
		if _, err := tx.ExecContext(ctx, s.q(q), args...); err != nil {
			return err
		}
	}
	for k, vs := range d.Facets {
		for _, v := range vs {
			if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO doc_facets (doc_id, key, value) VALUES (?,?,?) ON CONFLICT DO NOTHING`), d.ID, k, v); err != nil {
				return err
			}
		}
	}
	for _, id := range d.Idents {
		if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO doc_idents (ident, doc_id) VALUES (?,?) ON CONFLICT DO NOTHING`), id, d.ID); err != nil {
			return err
		}
	}
	for _, a := range d.Affected {
		if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO affected (doc_id, ecosystem, package, introduced, fixed, last_affected) VALUES (?,?,?,?,?,?)`),
			d.ID, kb.NormEcosystem(a.Ecosystem), kb.NormPackage(a.Ecosystem, a.Package), a.Introduced, a.Fixed, a.LastAffected); err != nil {
			return err
		}
	}
	return nil
}

func (s *sqlStore) deleteTx(ctx context.Context, tx *sql.Tx, id string) error {
	if q := s.d.ftsDeleteDoc(); q != "" {
		if _, err := tx.ExecContext(ctx, s.q(q), id); err != nil {
			return err
		}
	}
	_, err := tx.ExecContext(ctx, s.q(`DELETE FROM docs WHERE id = ?`), id)
	return err
}

func (s *sqlStore) Delete(ctx context.Context, ids ...string) (int, error) {
	if s.readOnly {
		return 0, errors.New("store opened read-only")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	n := 0
	for _, id := range ids {
		var x string
		if err := tx.QueryRowContext(ctx, s.q(`SELECT id FROM docs WHERE id = ?`), id).Scan(&x); err != nil {
			continue
		}
		if err := s.deleteTx(ctx, tx, id); err != nil {
			return n, err
		}
		n++
	}
	return n, tx.Commit()
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ---------------------------------------------------------------- filters

// filterSQL renders the hard metadata filter against docs alias d.
//
// Facet semantics: a curated doc that has no value for a facet key is
// treated as generic and matches (a Linux triage playbook has no language,
// so it still matches language=go). CVE records must carry the facet:
// absence means "unknown", and unknown CVEs would only add noise.
func filterSQL(f kb.Filter) (string, []any) {
	var w []string
	var args []any
	w = append(w, "d.tlp_rank <= ?")
	args = append(args, f.MaxTLP)
	if len(f.Kinds) > 0 {
		w = append(w, "d.kind IN ("+marks(len(f.Kinds))+")")
		for _, k := range f.Kinds {
			args = append(args, k)
		}
	}
	if r := kb.SeverityRank(f.MinSeverity); r > 0 {
		w = append(w, "(d.sev_rank IS NULL OR d.sev_rank >= ?)")
		args = append(args, r)
	}
	if f.KEVOnly {
		w = append(w, "d.kev = 1")
	}
	keys := make([]string, 0, len(f.Facets))
	for k := range f.Facets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		vals := f.Facets[k]
		if len(vals) == 0 {
			continue
		}
		w = append(w, `((d.kind <> 'cve' AND NOT EXISTS (SELECT 1 FROM doc_facets f WHERE f.doc_id = d.id AND f.key = ?))
			OR EXISTS (SELECT 1 FROM doc_facets f WHERE f.doc_id = d.id AND f.key = ? AND f.value IN (`+marks(len(vals))+`)))`)
		args = append(args, k, k)
		for _, v := range vals {
			args = append(args, kb.NormFacet(v))
		}
	}
	return strings.Join(w, " AND "), args
}

func marks(n int) string {
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}

const hitCols = `c.id, c.doc_id, c.ord, c.heading, c.body, c.tokens, d.kind, d.title, d.summary,
	COALESCE(d.severity, ''), d.priority, d.kev, d.tlp, d.untrusted, d.source, d.updated_at, d.review_by`

func scanHit(rows *sql.Rows, extra ...any) (kb.Hit, error) {
	var h kb.Hit
	var kev, untrusted int
	var upd, rev string
	dest := []any{&h.ChunkID, &h.DocID, &h.Ord, &h.Heading, &h.Body, &h.Tokens, &h.Kind, &h.Title, &h.Summary,
		&h.Severity, &h.Priority, &kev, &h.TLP, &untrusted, &h.Source, &upd, &rev}
	if err := rows.Scan(append(dest, extra...)...); err != nil {
		return h, err
	}
	h.KEV, h.Untrusted = kev == 1, untrusted == 1
	h.UpdatedAt, _ = time.Parse(time.RFC3339, upd)
	h.ReviewBy, _ = time.Parse(time.RFC3339, rev)
	return h, nil
}

// ---------------------------------------------------------------- retrieval

func (s *sqlStore) ByIdents(ctx context.Context, idents []string, f kb.Filter, k int) ([]kb.Hit, error) {
	if len(idents) == 0 {
		return nil, nil
	}
	where, fargs := filterSQL(f)
	args := make([]any, 0, len(idents)+len(fargs)+1)
	for _, id := range idents {
		args = append(args, kb.NormIdent(id))
	}
	args = append(args, fargs...)
	args = append(args, k)
	// rank: docs matching more identifiers first, then KEV, then severity
	q := `SELECT ` + hitCols + `, m.n FROM
		(SELECT doc_id, COUNT(*) AS n FROM doc_idents WHERE ident IN (` + marks(len(idents)) + `) GROUP BY doc_id) m
		JOIN docs d ON d.id = m.doc_id
		JOIN chunks c ON c.doc_id = d.id AND c.ord = 0
		WHERE ` + where + `
		ORDER BY m.n DESC, d.kev DESC, COALESCE(d.sev_rank, -1) DESC, d.id
		LIMIT ?`
	rows, err := s.db.QueryContext(ctx, s.q(q), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []kb.Hit
	for rows.Next() {
		var n int
		h, err := scanHit(rows, &n)
		if err != nil {
			return nil, err
		}
		h.Score = float64(n)
		out = append(out, h)
	}
	return out, rows.Err()
}

func (s *sqlStore) Lexical(ctx context.Context, terms []string, f kb.Filter, k int) ([]kb.Hit, error) {
	if len(terms) == 0 {
		return nil, nil
	}
	lx := s.d.lexical(terms)
	where, fargs := filterSQL(f)
	q := `SELECT ` + hitCols + `, ` + lx.score + ` AS score
		FROM ` + lx.from + ` JOIN docs d ON d.id = c.doc_id
		WHERE ` + lx.match + ` AND ` + where + `
		ORDER BY score DESC, c.id
		LIMIT ?`
	args := append(append(append(append([]any{}, lx.fromArgs...), lx.matchArgs...), fargs...), k)
	rows, err := s.db.QueryContext(ctx, s.q(q), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []kb.Hit
	for rows.Next() {
		var sc float64
		h, err := scanHit(rows, &sc)
		if err != nil {
			return nil, err
		}
		h.Score = sc
		out = append(out, h)
	}
	return out, rows.Err()
}

func (s *sqlStore) Vector(ctx context.Context, v []float32, model string, f kb.Filter, k int) ([]kb.Hit, error) {
	where, fargs := filterSQL(f)
	if s.d.vectorSearch() {
		q := `SELECT ` + hitCols + `, 1 - (c.embedding <=> ?::vector) AS score
			FROM chunks c JOIN docs d ON d.id = c.doc_id
			WHERE c.embed_model = ? AND c.embedding IS NOT NULL AND ` + where + `
			ORDER BY c.embedding <=> ?::vector
			LIMIT ?`
		p := s.d.vecParam(v)
		args := append(append([]any{p, model}, fargs...), p, k)
		rows, err := s.db.QueryContext(ctx, s.q(q), args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []kb.Hit
		for rows.Next() {
			var sc float64
			h, err := scanHit(rows, &sc)
			if err != nil {
				return nil, err
			}
			h.Score = sc
			out = append(out, h)
		}
		return out, rows.Err()
	}
	// SQLite: exact cosine in Go over the filtered rows. Fine to ~100k
	// chunks; beyond that use the PostgreSQL backend.
	q := `SELECT ` + hitCols + `, c.embedding
		FROM chunks c JOIN docs d ON d.id = c.doc_id
		WHERE c.embed_model = ? AND c.embedding IS NOT NULL AND ` + where
	rows, err := s.db.QueryContext(ctx, s.q(q), append([]any{model}, fargs...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []kb.Hit
	for rows.Next() {
		var blob []byte
		h, err := scanHit(rows, &blob)
		if err != nil {
			return nil, err
		}
		h.Score = cosine(v, decodeVec(blob))
		out = append(out, h)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Score > out[j].Score })
	if len(out) > k {
		out = out[:k]
	}
	return out, nil
}

// ---------------------------------------------------------------- reads

const docCols = `id, kind, title, summary, source, source_url, source_ver, license, COALESCE(severity,''), priority,
	kev, tlp, untrusted, content_hash, updated_at, review_by, meta`

func (s *sqlStore) loadDocs(ctx context.Context, where string, args ...any) ([]*kb.Doc, error) {
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT `+docCols+` FROM docs d WHERE `+where+` ORDER BY d.id LIMIT 200`), args...)
	if err != nil {
		return nil, err
	}
	var docs []*kb.Doc
	idx := map[string]*kb.Doc{}
	for rows.Next() {
		d := &kb.Doc{Facets: map[string][]string{}}
		var kev, untrusted int
		var upd, rev, meta string
		if err := rows.Scan(&d.ID, &d.Kind, &d.Title, &d.Summary, &d.Source, &d.SourceURL, &d.SourceVer, &d.License,
			&d.Severity, &d.Priority, &kev, &d.TLP, &untrusted, &d.ContentHash, &upd, &rev, &meta); err != nil {
			rows.Close()
			return nil, err
		}
		d.KEV, d.Untrusted = kev == 1, untrusted == 1
		d.UpdatedAt, _ = time.Parse(time.RFC3339, upd)
		d.ReviewBy, _ = time.Parse(time.RFC3339, rev)
		d.Meta = json.RawMessage(meta)
		docs = append(docs, d)
		idx[d.ID] = d
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(docs) == 0 {
		return docs, err
	}
	ids := make([]any, 0, len(docs))
	for _, d := range docs {
		ids = append(ids, d.ID)
	}
	in := marks(len(ids))
	if rows, err = s.db.QueryContext(ctx, s.q(`SELECT doc_id, key, value FROM doc_facets WHERE doc_id IN (`+in+`) ORDER BY key, value`), ids...); err != nil {
		return nil, err
	}
	for rows.Next() {
		var id, k, v string
		if err := rows.Scan(&id, &k, &v); err != nil {
			rows.Close()
			return nil, err
		}
		idx[id].Facets[k] = append(idx[id].Facets[k], v)
	}
	rows.Close()
	if rows, err = s.db.QueryContext(ctx, s.q(`SELECT doc_id, ident FROM doc_idents WHERE doc_id IN (`+in+`) ORDER BY ident`), ids...); err != nil {
		return nil, err
	}
	for rows.Next() {
		var id, v string
		if err := rows.Scan(&id, &v); err != nil {
			rows.Close()
			return nil, err
		}
		idx[id].Idents = append(idx[id].Idents, v)
	}
	rows.Close()
	if rows, err = s.db.QueryContext(ctx, s.q(`SELECT doc_id, ecosystem, package, introduced, fixed, last_affected FROM affected WHERE doc_id IN (`+in+`)`), ids...); err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var a kb.Affected
		if err := rows.Scan(&id, &a.Ecosystem, &a.Package, &a.Introduced, &a.Fixed, &a.LastAffected); err != nil {
			return nil, err
		}
		idx[id].Affected = append(idx[id].Affected, a)
	}
	return docs, rows.Err()
}

// Get returns a doc and its chunks. Docs above the caller's TLP clearance
// are reported as not found so their existence does not leak.
func (s *sqlStore) Get(ctx context.Context, id string, maxTLP int) (*kb.Doc, []kb.Chunk, error) {
	docs, err := s.loadDocs(ctx, `d.id = ? AND d.tlp_rank <= ?`, id, maxTLP)
	if err != nil {
		return nil, nil, err
	}
	if len(docs) == 0 {
		return nil, nil, ErrNotFound
	}
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT id, ord, heading, body, tokens FROM chunks WHERE doc_id = ? ORDER BY ord`), id)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var chunks []kb.Chunk
	for rows.Next() {
		c := kb.Chunk{DocID: id}
		if err := rows.Scan(&c.ID, &c.Ord, &c.Heading, &c.Body, &c.Tokens); err != nil {
			return nil, nil, err
		}
		chunks = append(chunks, c)
	}
	return docs[0], chunks, rows.Err()
}

func (s *sqlStore) DocsByIdent(ctx context.Context, ident string, maxTLP int) ([]*kb.Doc, error) {
	return s.loadDocs(ctx, `d.tlp_rank <= ? AND d.id IN (SELECT doc_id FROM doc_idents WHERE ident = ?)`, maxTLP, kb.NormIdent(ident))
}

func (s *sqlStore) DocsByPackage(ctx context.Context, ecosystem, pkg string, maxTLP int) ([]*kb.Doc, error) {
	return s.loadDocs(ctx, `d.tlp_rank <= ? AND d.id IN (SELECT doc_id FROM affected WHERE ecosystem = ? AND package = ?)`,
		maxTLP, kb.NormEcosystem(ecosystem), kb.NormPackage(ecosystem, pkg))
}

func (s *sqlStore) Facets(ctx context.Context, maxTLP int) (map[string]map[string]int, error) {
	out := map[string]map[string]int{"kind": {}}
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT f.key, f.value, COUNT(*) FROM doc_facets f JOIN docs d ON d.id = f.doc_id
		WHERE d.tlp_rank <= ? AND f.key NOT IN ('package', 'cwe') GROUP BY f.key, f.value`), maxTLP)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var k, v string
		var n int
		if err := rows.Scan(&k, &v, &n); err != nil {
			rows.Close()
			return nil, err
		}
		if out[k] == nil {
			out[k] = map[string]int{}
		}
		out[k][v] = n
	}
	rows.Close()
	rows, err = s.db.QueryContext(ctx, s.q(`SELECT kind, COUNT(*) FROM docs d WHERE d.tlp_rank <= ? GROUP BY kind`), maxTLP)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			return nil, err
		}
		out["kind"][k] = n
	}
	return out, rows.Err()
}

func (s *sqlStore) Stats(ctx context.Context) (*Stats, error) {
	st := &Stats{Docs: map[string]int{}, Backend: s.d.name()}
	rows, err := s.db.QueryContext(ctx, `SELECT kind, COUNT(*) FROM docs GROUP BY kind`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			rows.Close()
			return nil, err
		}
		st.Docs[k] = n
	}
	rows.Close()
	row := s.db.QueryRowContext(ctx, s.q(`SELECT (SELECT COUNT(*) FROM chunks), (SELECT COUNT(*) FROM chunks WHERE embedding IS NOT NULL),
		(SELECT COUNT(*) FROM docs WHERE review_by <> '' AND review_by < ?), (SELECT COALESCE(MAX(ingested_at),'') FROM docs),
		(SELECT COALESCE(MAX(version),0) FROM schema_migrations)`), nowISO())
	if err := row.Scan(&st.Chunks, &st.Embedded, &st.Stale, &st.LastIngest, &st.SchemaVer); err != nil {
		return nil, err
	}
	return st, nil
}

func (s *sqlStore) StaleDocs(ctx context.Context, now time.Time) ([]StaleDoc, error) {
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT id, title, review_by FROM docs WHERE review_by <> '' AND review_by < ? ORDER BY review_by`), now.UTC().Format(time.RFC3339))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StaleDoc
	for rows.Next() {
		var d StaleDoc
		if err := rows.Scan(&d.ID, &d.Title, &d.ReviewBy); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *sqlStore) ListIDs(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM docs ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func (s *sqlStore) ChunksMissingEmbedding(ctx context.Context, model string, limit int) ([]kb.Chunk, error) {
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT c.id, c.doc_id, c.ord, c.heading, c.body, d.title FROM chunks c JOIN docs d ON d.id = c.doc_id
		WHERE c.embedding IS NULL OR c.embed_model IS NULL OR c.embed_model <> ? ORDER BY c.id LIMIT ?`), model, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []kb.Chunk
	for rows.Next() {
		var c kb.Chunk
		var title string
		if err := rows.Scan(&c.ID, &c.DocID, &c.Ord, &c.Heading, &c.Body, &title); err != nil {
			return nil, err
		}
		// embed with title + heading so a section keeps its context
		c.Body = title + "\n" + c.Heading + "\n" + c.Body
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *sqlStore) SetEmbeddings(ctx context.Context, model string, ids []string, vecs [][]float32) error {
	if s.readOnly {
		return errors.New("store opened read-only")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	cast := "?"
	if s.d.vectorSearch() {
		cast = "?::vector"
	}
	for i, id := range ids {
		if _, err := tx.ExecContext(ctx, s.q(`UPDATE chunks SET embed_model = ?, embedding = `+cast+` WHERE id = ?`), model, s.d.vecParam(vecs[i]), id); err != nil {
			return err
		}
	}
	return tx.Commit()
}
