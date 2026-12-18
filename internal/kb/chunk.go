// SPDX-License-Identifier: AGPL-3.0-or-later

package kb

import (
	"fmt"
	"strings"
)

// Chunking rules (token counts are EstimateTokens):
//   - Split Markdown at H2/H3 headings; a chunk's Heading is "H2 > H3".
//   - Sections under MinChunkTokens merge into the previous chunk.
//   - Sections over MaxChunkTokens split at blank lines outside code fences.
//   - A code fence is never split unless it alone exceeds HardMaxTokens.
//   - No overlap: each chunk carries its heading path, which is enough context
//     for procedural text and keeps the index small.
const (
	MinChunkTokens = 60
	MaxChunkTokens = 450
	HardMaxTokens  = 900
)

type section struct {
	heading string
	lines   []string
}

// ChunkMarkdown splits a Markdown body (frontmatter already removed) into chunks.
func ChunkMarkdown(docID, body string) []Chunk {
	var secs []section
	cur := section{heading: ""}
	var h2 string
	inFence := false
	for _, ln := range strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(ln)
		if strings.HasPrefix(t, "```") || strings.HasPrefix(t, "~~~") {
			inFence = !inFence
		}
		if !inFence && (strings.HasPrefix(t, "## ") || strings.HasPrefix(t, "### ")) {
			if len(cur.lines) > 0 || cur.heading != "" {
				secs = append(secs, cur)
			}
			title := strings.TrimSpace(strings.TrimLeft(t, "#"))
			if strings.HasPrefix(t, "## ") {
				h2 = title
				cur = section{heading: title}
			} else {
				hp := title
				if h2 != "" {
					hp = h2 + " > " + title
				}
				cur = section{heading: hp}
			}
			continue
		}
		if !inFence && strings.HasPrefix(t, "# ") && len(secs) == 0 && len(cur.lines) == 0 {
			continue // document title duplicates Doc.Title
		}
		cur.lines = append(cur.lines, ln)
	}
	secs = append(secs, cur)

	var out []Chunk
	add := func(heading, text string) {
		text = strings.TrimSpace(text)
		if text == "" {
			return
		}
		out = append(out, Chunk{Heading: heading, Body: text, Tokens: EstimateTokens(text)})
	}
	for _, s := range secs {
		text := strings.TrimSpace(strings.Join(s.lines, "\n"))
		if text == "" {
			continue
		}
		tok := EstimateTokens(text)
		if tok < MinChunkTokens && len(out) > 0 && out[len(out)-1].Tokens+tok <= MaxChunkTokens {
			prev := &out[len(out)-1]
			if s.heading != "" {
				text = "**" + s.heading + "**\n" + text
			}
			prev.Body += "\n\n" + text
			prev.Tokens = EstimateTokens(prev.Body)
			continue
		}
		if tok <= MaxChunkTokens {
			add(s.heading, text)
			continue
		}
		for i, part := range splitParagraphs(text) {
			h := s.heading
			if i > 0 {
				h = fmt.Sprintf("%s (cont. %d)", s.heading, i)
			}
			add(h, part)
		}
	}
	for i := range out {
		out[i].DocID = docID
		out[i].Ord = i
		out[i].ID = fmt.Sprintf("%s#%d", docID, i)
	}
	return out
}

// splitParagraphs packs blank-line separated blocks (fences kept whole) into
// parts of at most MaxChunkTokens.
func splitParagraphs(text string) []string {
	var blocks []string
	var b strings.Builder
	inFence := false
	for _, ln := range strings.Split(text, "\n") {
		t := strings.TrimSpace(ln)
		if strings.HasPrefix(t, "```") || strings.HasPrefix(t, "~~~") {
			inFence = !inFence
		}
		if !inFence && t == "" {
			if b.Len() > 0 {
				blocks = append(blocks, b.String())
				b.Reset()
			}
			continue
		}
		b.WriteString(ln)
		b.WriteByte('\n')
	}
	if b.Len() > 0 {
		blocks = append(blocks, b.String())
	}
	var parts []string
	var cur strings.Builder
	flush := func() {
		if s := strings.TrimSpace(cur.String()); s != "" {
			parts = append(parts, s)
		}
		cur.Reset()
	}
	for _, blk := range blocks {
		if EstimateTokens(blk) > HardMaxTokens {
			flush()
			parts = append(parts, hardSplit(blk)...)
			continue
		}
		if EstimateTokens(cur.String()+blk) > MaxChunkTokens {
			flush()
		}
		cur.WriteString(blk)
		cur.WriteString("\n")
	}
	flush()
	return parts
}

func hardSplit(s string) []string {
	var parts []string
	var cur strings.Builder
	for _, ln := range strings.Split(s, "\n") {
		if EstimateTokens(cur.String()+ln) > MaxChunkTokens && cur.Len() > 0 {
			parts = append(parts, strings.TrimSpace(cur.String()))
			cur.Reset()
		}
		cur.WriteString(ln)
		cur.WriteByte('\n')
	}
	if s := strings.TrimSpace(cur.String()); s != "" {
		parts = append(parts, s)
	}
	return parts
}

// Truncate cuts text to roughly maxTokens on a line boundary when possible.
func Truncate(s string, maxTokens int) (string, bool) {
	if EstimateTokens(s) <= maxTokens {
		return s, false
	}
	limit := maxTokens * 4
	if limit <= 0 {
		return "", true
	}
	if limit > len(s) {
		limit = len(s)
	}
	cut := s[:limit]
	if i := strings.LastIndexByte(cut, '\n'); i > limit/2 {
		cut = cut[:i]
	}
	// do not split a UTF-8 sequence
	for len(cut) > 0 && cut[len(cut)-1]&0xC0 == 0x80 {
		cut = cut[:len(cut)-1]
	}
	if len(cut) > 0 && cut[len(cut)-1] >= 0xC0 {
		cut = cut[:len(cut)-1]
	}
	return strings.TrimRight(cut, " \n") + " …", true
}
