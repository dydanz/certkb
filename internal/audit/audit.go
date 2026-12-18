// SPDX-License-Identifier: AGPL-3.0-or-later

// Package audit records which knowledge was served to whom. One JSON line
// per tool call, hash-chained so deletions or edits are detectable:
// each record's "prev" is the SHA-256 of the previous line.
package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/dydanz/sec-agent/internal/kb"
)

// QueryMode controls how query text is stored: "redacted" (default: secrets,
// IPs, emails, hashes and user paths removed), "hash" (SHA-256 only) or "none".
type QueryMode string

type Record struct {
	Time       string   `json:"ts"`
	Principal  string   `json:"principal"`
	Session    string   `json:"session,omitempty"`
	Transport  string   `json:"transport"`
	Tool       string   `json:"tool"`
	IncidentID string   `json:"incident_id,omitempty"`
	Query      string   `json:"query,omitempty"`
	QueryHash  string   `json:"query_sha256,omitempty"`
	Filters    any      `json:"filters,omitempty"`
	Served     []string `json:"served"` // doc_id#section served to the agent
	Tokens     int      `json:"tokens"`
	LatencyMS  int64    `json:"latency_ms"`
	Error      string   `json:"error,omitempty"`
	Prev       string   `json:"prev"`
}

type Logger struct {
	mu   sync.Mutex
	w    io.Writer
	f    *os.File
	prev string
	mode QueryMode
}

// Open appends to path ("-" = stderr, "" = discard) and resumes the chain
// from the file's last line.
func Open(path string, mode QueryMode) (*Logger, error) {
	if mode == "" {
		mode = "redacted"
	}
	l := &Logger{mode: mode, prev: "genesis"}
	switch path {
	case "":
		l.w = io.Discard
		return l, nil
	case "-":
		l.w = os.Stderr
		return l, nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	if last, err := lastLine(f); err != nil {
		f.Close()
		return nil, err
	} else if last != nil {
		l.prev = sum(last)
	}
	l.f, l.w = f, f
	return l, nil
}

func (l *Logger) Close() error {
	if l.f != nil {
		return l.f.Close()
	}
	return nil
}

// Log fills Time, Query/QueryHash and Prev and writes the record.
func (l *Logger) Log(r Record, rawQuery string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	r.Time = time.Now().UTC().Format(time.RFC3339Nano)
	if rawQuery != "" {
		h := sha256.Sum256([]byte(rawQuery))
		r.QueryHash = hex.EncodeToString(h[:])
		switch l.mode {
		case "redacted":
			r.Query = kb.RedactForLog(rawQuery)
		case "hash", "none":
		}
		if l.mode == "none" {
			r.QueryHash = ""
		}
	}
	r.Prev = l.prev
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if _, err := l.w.Write(append(b, '\n')); err != nil {
		return err
	}
	if l.f != nil {
		_ = l.f.Sync()
	}
	l.prev = sum(b)
	return nil
}

func sum(b []byte) string {
	h := sha256.Sum256(bytes.TrimRight(b, "\n"))
	return hex.EncodeToString(h[:])
}

func lastLine(f *os.File) ([]byte, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	var last []byte
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		if len(bytes.TrimSpace(sc.Bytes())) > 0 {
			last = append(last[:0], sc.Bytes()...)
		}
	}
	return last, sc.Err()
}

// Verify checks the chain of an audit file; it returns the number of
// records and the first broken line (1-based), or 0 when intact.
func Verify(path string) (int, int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	prev, n := "genesis", 0
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		n++
		var r struct {
			Prev string `json:"prev"`
		}
		if err := json.Unmarshal(line, &r); err != nil {
			return n, n, fmt.Errorf("line %d: %w", n, err)
		}
		if r.Prev != prev {
			return n, n, errors.New("hash chain broken")
		}
		prev = sum(line)
	}
	return n, 0, sc.Err()
}
