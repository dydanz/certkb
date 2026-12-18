// SPDX-License-Identifier: AGPL-3.0-or-later

package kb

import (
	"regexp"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// ---- identifiers -----------------------------------------------------------

var identRes = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,7}\b`),
	regexp.MustCompile(`(?i)\bGHSA(-[23456789cfghjmpqrvwx]{4}){3}\b`),
	regexp.MustCompile(`(?i)\bGO-\d{4}-\d{4,}\b`),
	regexp.MustCompile(`(?i)\bCWE-\d{1,5}\b`),
	regexp.MustCompile(`\bT\d{4}(\.\d{3})?\b`), // ATT&CK technique
	regexp.MustCompile(`(?i)\bpkg:[a-z]+/[^\s"'<>]+`),
}

// ExtractIdents returns normalised exact identifiers found in s.
func ExtractIdents(s string) []string {
	seen := map[string]bool{}
	var out []string
	for _, re := range identRes {
		for _, m := range re.FindAllString(s, -1) {
			id := NormIdent(m)
			if !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	return out
}

// NormIdent upper-cases advisory IDs and lower-cases package-like names.
func NormIdent(s string) string {
	s = strings.TrimSpace(s)
	u := strings.ToUpper(s)
	for _, p := range []string{"CVE-", "GHSA-", "GO-", "CWE-"} {
		if strings.HasPrefix(u, p) {
			if p == "GHSA-" {
				return "GHSA-" + strings.ToLower(s[5:])
			}
			return u
		}
	}
	if len(s) >= 5 && (s[0] == 'T' || s[0] == 't') && s[1] >= '0' && s[1] <= '9' {
		return u
	}
	return strings.ToLower(s)
}

// QueryTerms splits free text into search terms: words, package paths
// (golang.org/x/net, net/http) and quoted error strings are kept intact.
func QueryTerms(q string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(t string) {
		t = strings.Trim(t, ".,;:()[]{}<>!?`'\"")
		if len(t) < 2 || stopword[strings.ToLower(t)] || seen[strings.ToLower(t)] {
			return
		}
		seen[strings.ToLower(t)] = true
		out = append(out, t)
	}
	// quoted phrases first ("tls: bad certificate")
	for {
		i := strings.IndexByte(q, '"')
		if i < 0 {
			break
		}
		j := strings.IndexByte(q[i+1:], '"')
		if j < 0 {
			break
		}
		add(q[i+1 : i+1+j])
		q = q[:i] + " " + q[i+2+j:]
	}
	for _, f := range strings.FieldsFunc(q, func(r rune) bool {
		return unicode.IsSpace(r) || r == ',' || r == ';'
	}) {
		add(f)
	}
	return out
}

var stopword = map[string]bool{}

func init() {
	for _, w := range strings.Fields(`a an and are as at be by for from has have how i in into is it its of on or
		that the this to was we what when where which while with without do does doing should can our my
		me you your service services running run need find check checks please using use`) {
		stopword[w] = true
	}
}

// ---- untrusted text -------------------------------------------------------

var (
	ctrlRe   = regexp.MustCompile("[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]")
	mdLinkRe = regexp.MustCompile(`!?\[([^\]]*)\]\([^)]*\)`)
	b64Re    = regexp.MustCompile(`[A-Za-z0-9+/=]{200,}`)
	injectRe = regexp.MustCompile(`(?i)(ignore (all|any|the)? ?(previous|prior|above)|disregard (the|all|previous)|you are (now )?(an? )?(ai|assistant|claude)` +
		`|system prompt|as an ai|assistant[:,]|run the following|execute (this|the following)|<\s*/?\s*(system|instructions?)\s*>)`)
)

// SanitizeUntrusted normalises third-party text (CVE descriptions, advisory
// details) and reports whether it looks like a prompt-injection attempt.
// Same rules as pipeline/common.py sanitize().
func SanitizeUntrusted(s string, maxChars int) (string, bool) {
	if s == "" {
		return "", false
	}
	t := norm.NFKC.String(s)
	t = ctrlRe.ReplaceAllString(t, "")
	t = mdLinkRe.ReplaceAllString(t, "$1")
	t = b64Re.ReplaceAllString(t, "[base64 removed]")
	t = strings.Join(strings.Fields(t), " ")
	suspect := injectRe.MatchString(t)
	if maxChars > 0 && len(t) > maxChars {
		t, _ = Truncate(t, maxChars/4)
	}
	return t, suspect
}

// ---- secret / artifact redaction -----------------------------------------

type redactRule struct {
	re   *regexp.Regexp
	repl string
}

// Secrets: always redacted, at ingestion and in audit logs.
var secretRules = []redactRule{
	{regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`), "[REDACTED:private-key]"},
	{regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`), "[REDACTED:aws-key-id]"},
	{regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36,}\b`), "[REDACTED:github-token]"},
	{regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}\b`), "[REDACTED:slack-token]"},
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`), "[REDACTED:jwt]"},
	{regexp.MustCompile(`(?i)\b(bearer)\s+[A-Za-z0-9._~+/-]{16,}=*`), "$1 [REDACTED:token]"},
	{regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|api[_-]?key|token)\s*[:=]\s*("[^"]{4,}"|'[^']{4,}'|[^\s"']{4,})`), "$1=[REDACTED]"},
}

// Incident artifacts: redacted from audit logs (queries can carry victim
// data) but kept in curated KB content, where IPs are usually examples.
var artifactRules = []redactRule{
	{regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`), "[email]"},
	{regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b`), "[ipv4]"},
	{regexp.MustCompile(`\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b`), "[ipv6]"},
	{regexp.MustCompile(`\b[0-9a-fA-F]{32,128}\b`), "[hash]"},
	{regexp.MustCompile(`(?i)(/home/|/Users/|C:\\Users\\)[^/\\\s]+`), "${1}[user]"},
}

// RedactSecrets removes credentials and keys. It returns the redacted text and
// the number of replacements.
func RedactSecrets(s string) (string, int) { return apply(s, secretRules) }

// RedactForLog removes secrets and incident artifacts (emails, IPs, hashes,
// user paths) before text is written to the audit log.
func RedactForLog(s string) string {
	s, _ = apply(s, secretRules)
	s, _ = apply(s, artifactRules)
	return s
}

func apply(s string, rules []redactRule) (string, int) {
	n := 0
	for _, r := range rules {
		if m := r.re.FindAllStringIndex(s, -1); len(m) > 0 {
			n += len(m)
			s = r.re.ReplaceAllString(s, r.repl)
		}
	}
	return s, n
}
