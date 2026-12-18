// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/dydanz/sec-agent/internal/kb"
)

// TokenEntry is one line of the tokens file. Only the SHA-256 of a token is
// stored; issue tokens with `certkb token new`.
type TokenEntry struct {
	Name    string `json:"name"`
	SHA256  string `json:"sha256"`
	MaxTLP  string `json:"max_tlp"`
	Expires string `json:"expires,omitempty"` // YYYY-MM-DD
}

type tokenRec struct {
	name    string
	sum     []byte
	maxTLP  int
	expires time.Time
}

// LoadTokens reads and validates the tokens file.
func LoadTokens(path string) ([]tokenRec, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var entries []TokenEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var out []tokenRec
	for _, e := range entries {
		sum, err := hex.DecodeString(e.SHA256)
		if err != nil || len(sum) != 32 || e.Name == "" {
			return nil, fmt.Errorf("token %q: need name and 64-hex sha256", e.Name)
		}
		tlp, ok := kb.TLPRank(e.MaxTLP)
		if !ok {
			return nil, fmt.Errorf("token %q: max_tlp %q invalid", e.Name, e.MaxTLP)
		}
		r := tokenRec{name: e.Name, sum: sum, maxTLP: tlp}
		if e.Expires != "" {
			if r.expires, err = time.Parse("2006-01-02", e.Expires); err != nil {
				return nil, fmt.Errorf("token %q: expires: %w", e.Name, err)
			}
		}
		out = append(out, r)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no tokens", path)
	}
	return out, nil
}

func verifier(tokens []tokenRec) auth.TokenVerifier {
	return func(_ context.Context, tok string, _ *http.Request) (*auth.TokenInfo, error) {
		sum := sha256.Sum256([]byte(tok))
		var hit *tokenRec
		for i := range tokens { // constant time per entry; scan all
			if subtle.ConstantTimeCompare(sum[:], tokens[i].sum) == 1 {
				hit = &tokens[i]
			}
		}
		if hit == nil {
			return nil, auth.ErrInvalidToken
		}
		exp := hit.expires
		if exp.IsZero() {
			exp = time.Now().Add(24 * time.Hour)
		} else {
			exp = exp.Add(24 * time.Hour) // valid through the expiry date
		}
		if time.Now().After(exp) {
			return nil, auth.ErrInvalidToken
		}
		return &auth.TokenInfo{UserID: hit.name, Expiration: exp, Extra: map[string]any{"max_tlp": hit.maxTLP}}, nil
	}
}

// HTTPHandler serves Streamable HTTP MCP at /mcp (bearer auth required) plus
// /healthz (liveness) and /readyz (database reachable).
func (s *Server) HTTPHandler(mcpSrv *mcp.Server, tokens []tokenRec) http.Handler {
	mux := http.NewServeMux()
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return mcpSrv },
		&mcp.StreamableHTTPOptions{Logger: s.log, SessionTimeout: 30 * time.Minute, MaxRequestBodyBytes: 1 << 20,
			// browsers cannot send the bearer token cross-site anyway; this
			// also rejects cross-origin requests outright (defense in depth)
			CrossOriginProtection: http.NewCrossOriginProtection()})
	mux.Handle("/mcp", auth.RequireBearerToken(verifier(tokens), nil)(h))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := s.st.Ping(ctx); err != nil {
			http.Error(w, "db unavailable", http.StatusServiceUnavailable)
			return
		}
		st, err := s.st.Stats(ctx)
		if err != nil {
			http.Error(w, "db error", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"status": "ready", "version": Version, "backend": st.Backend,
			"schema": st.SchemaVer, "docs": st.Docs, "last_ingest": st.LastIngest, "stale_docs": st.Stale})
	})
	return securityHeaders(mux)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		if !strings.HasPrefix(r.URL.Path, "/mcp") && r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		next.ServeHTTP(w, r)
	})
}
