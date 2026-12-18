// SPDX-License-Identifier: AGPL-3.0-or-later

// Package store persists the knowledge base in SQLite (single binary, local
// and small teams) or PostgreSQL + pgvector (shared team server). Both use
// database/sql and the same schema shape; a dialect covers the differences
// (placeholders, full-text search, vector search).
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"

	"github.com/dydanz/sec-agent/internal/kb"
)

var ErrNotFound = errors.New("not found")

// Item is one document and its chunks, ready to upsert.
type Item struct {
	Doc    *kb.Doc
	Chunks []kb.Chunk
}

type Counts struct {
	Added, Updated, Unchanged int
}

type Stats struct {
	Docs       map[string]int `json:"docs_by_kind"`
	Chunks     int            `json:"chunks"`
	Embedded   int            `json:"chunks_embedded"`
	Stale      int            `json:"stale_docs"`
	LastIngest string         `json:"last_ingest"`
	SchemaVer  int            `json:"schema_version"`
	Backend    string         `json:"backend"`
}

type StaleDoc struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	ReviewBy string `json:"review_by"`
}

// Store is the full persistence API. The MCP server only uses the read side;
// it opens the store read-only.
type Store interface {
	kb.Backend
	Migrate(ctx context.Context) error
	UpsertMany(ctx context.Context, items []Item) (Counts, error)
	Delete(ctx context.Context, ids ...string) (int, error)
	Get(ctx context.Context, id string, maxTLP int) (*kb.Doc, []kb.Chunk, error)
	DocsByIdent(ctx context.Context, ident string, maxTLP int) ([]*kb.Doc, error)
	DocsByPackage(ctx context.Context, ecosystem, pkg string, maxTLP int) ([]*kb.Doc, error)
	Facets(ctx context.Context, maxTLP int) (map[string]map[string]int, error)
	Stats(ctx context.Context) (*Stats, error)
	StaleDocs(ctx context.Context, now time.Time) ([]StaleDoc, error)
	ListIDs(ctx context.Context) ([]string, error)
	ChunksMissingEmbedding(ctx context.Context, model string, limit int) ([]kb.Chunk, error)
	SetEmbeddings(ctx context.Context, model string, chunkIDs []string, vecs [][]float32) error
	Ping(ctx context.Context) error
	Close() error
}

// Open picks the backend from the DSN:
//
//	sqlite:/path/kb.db            (or a bare path ending in .db)
//	postgres://user@host/db       (pgvector extension required)
//
// readOnly opens SQLite with mode=ro + query_only and sets
// default_transaction_read_only on PostgreSQL sessions.
func Open(dsn string, readOnly bool) (Store, error) {
	switch {
	case strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://"):
		if readOnly {
			sep := "?"
			if strings.Contains(dsn, "?") {
				sep = "&"
			}
			dsn += sep + "default_transaction_read_only=on"
		}
		db, err := sql.Open("pgx", dsn)
		if err != nil {
			return nil, err
		}
		db.SetMaxOpenConns(16)
		db.SetMaxIdleConns(8)
		db.SetConnMaxIdleTime(5 * time.Minute)
		return &sqlStore{db: db, d: postgresDialect{}, readOnly: readOnly}, nil
	case strings.HasPrefix(dsn, "sqlite:") || strings.HasSuffix(dsn, ".db"):
		path := strings.TrimPrefix(dsn, "sqlite:")
		q := "_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)"
		if readOnly {
			q = "mode=ro&_pragma=busy_timeout(5000)&_pragma=query_only(1)"
		}
		db, err := sql.Open("sqlite", "file:"+path+"?"+q)
		if err != nil {
			return nil, err
		}
		if !readOnly {
			db.SetMaxOpenConns(1) // one writer; avoids SQLITE_BUSY during ingest
		} else {
			db.SetMaxOpenConns(8)
		}
		return &sqlStore{db: db, d: sqliteDialect{}, readOnly: readOnly}, nil
	}
	return nil, fmt.Errorf("unsupported DSN %q (want sqlite:/path.db or postgres://...)", dsn)
}
