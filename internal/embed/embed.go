// SPDX-License-Identifier: AGPL-3.0-or-later

// Package embed provides embedding clients. Embeddings are optional: the
// server works on identifiers + full-text alone and adds the vector channel
// when an embedder is configured.
package embed

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/dydanz/sec-agent/internal/kb"
)

// OpenAICompat calls POST {BaseURL}/embeddings with {"model","input"}.
// Works with self-hosted Ollama (/v1), llama.cpp server, vLLM, TEI and any
// OpenAI-compatible gateway. Keep the base URL on a trusted network: query
// text is sent to it.
type OpenAICompat struct {
	BaseURL string
	ModelID string
	APIKey  string
	HTTP    *http.Client
}

func NewOpenAICompat(baseURL, model, apiKey string) *OpenAICompat {
	return &OpenAICompat{
		BaseURL: strings.TrimRight(baseURL, "/"), ModelID: model, APIKey: apiKey,
		HTTP: &http.Client{Timeout: 3 * time.Second},
	}
}

func (o *OpenAICompat) Model() string { return o.ModelID }

func (o *OpenAICompat) Embed(ctx context.Context, texts []string) ([][]float32, error) {
	body, _ := json.Marshal(map[string]any{"model": o.ModelID, "input": texts})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.BaseURL+"/embeddings", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if o.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+o.APIKey)
	}
	resp, err := o.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("embeddings: HTTP %d: %s", resp.StatusCode, b)
	}
	var out struct {
		Data []struct {
			Index     int       `json:"index"`
			Embedding []float32 `json:"embedding"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(&out); err != nil {
		return nil, err
	}
	if len(out.Data) != len(texts) {
		return nil, fmt.Errorf("embeddings: got %d vectors for %d inputs", len(out.Data), len(texts))
	}
	vecs := make([][]float32, len(texts))
	for _, d := range out.Data {
		if d.Index < 0 || d.Index >= len(vecs) {
			return nil, fmt.Errorf("embeddings: bad index %d", d.Index)
		}
		vecs[d.Index] = d.Embedding
	}
	return vecs, nil
}

// Hashing is a deterministic bag-of-words embedder (feature hashing). It is
// NOT semantic; it exists so tests and air-gapped demos exercise the vector
// channel without a model server. Model name: "hash-<dim>".
type Hashing struct{ Dim int }

func (h Hashing) Model() string { return fmt.Sprintf("hash-%d", h.Dim) }

func (h Hashing) Embed(_ context.Context, texts []string) ([][]float32, error) {
	out := make([][]float32, len(texts))
	for i, t := range texts {
		v := make([]float32, h.Dim)
		for _, w := range kb.QueryTerms(strings.ToLower(t)) {
			f := fnv.New32a()
			f.Write([]byte(w))
			x := f.Sum32()
			sign := float32(1)
			if x&1 == 1 {
				sign = -1
			}
			v[int(x>>1)%h.Dim] += sign
		}
		var n float64
		for _, x := range v {
			n += float64(x * x)
		}
		if n > 0 {
			s := float32(1 / math.Sqrt(n))
			for j := range v {
				v[j] *= s
			}
		}
		out[i] = v
	}
	return out, nil
}

// FromConfig builds an embedder from "provider" settings; "" disables.
func FromConfig(url, model, apiKey string) (kb.Embedder, error) {
	switch {
	case url == "":
		return nil, nil
	case strings.HasPrefix(url, "hash:"):
		var dim int
		fmt.Sscanf(strings.TrimPrefix(url, "hash:"), "%d", &dim)
		if dim <= 0 {
			dim = 256
		}
		return Hashing{Dim: dim}, nil
	case strings.HasPrefix(url, "http://") || strings.HasPrefix(url, "https://"):
		if model == "" {
			return nil, fmt.Errorf("embedding model required with %s", url)
		}
		return NewOpenAICompat(url, model, apiKey), nil
	}
	return nil, fmt.Errorf("unsupported embed URL %q", url)
}
