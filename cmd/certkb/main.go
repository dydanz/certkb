// SPDX-License-Identifier: AGPL-3.0-or-later

// Command certkb runs the CERT Knowledge MCP server and its admin commands.
//
//	certkb migrate
//	certkb ingest md knowledge/ [--prune]
//	certkb ingest osv Go-all.zip [--mirror mirror/vuln.db]
//	certkb ingest mirror mirror/vuln.db
//	certkb embed
//	certkb search "ssh brute force" --os linux --phase triage
//	certkb lookup --ecosystem go --package golang.org/x/net --version v0.17.0
//	certkb serve --transport stdio | --transport http --addr :8080 --tokens tokens.json
//
// Configuration: CERTKB_DSN (default sqlite:./certkb.db), CERTKB_EMBED_URL,
// CERTKB_EMBED_MODEL, CERTKB_EMBED_KEY, CERTKB_AUDIT.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/dydanz/sec-agent/internal/audit"
	"github.com/dydanz/sec-agent/internal/embed"
	"github.com/dydanz/sec-agent/internal/ingest"
	"github.com/dydanz/sec-agent/internal/kb"
	"github.com/dydanz/sec-agent/internal/server"
	"github.com/dydanz/sec-agent/internal/store"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})) // stdout is the stdio transport
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "migrate":
		err = cmdMigrate(ctx)
	case "ingest":
		err = cmdIngest(ctx, log, os.Args[2:])
	case "seed":
		err = cmdSeed(ctx, log, os.Args[2:])
	case "embed":
		err = cmdEmbed(ctx, os.Args[2:])
	case "search":
		err = cmdSearch(ctx, log, os.Args[2:])
	case "get":
		err = cmdGet(ctx, os.Args[2:])
	case "lookup":
		err = cmdLookup(ctx, log, os.Args[2:])
	case "pack":
		err = cmdPack(ctx, os.Args[2:])
	case "stats":
		err = cmdStats(ctx)
	case "stale":
		err = cmdStale(ctx)
	case "lint":
		err = cmdLint(os.Args[2:])
	case "delete":
		err = cmdDelete(ctx, os.Args[2:])
	case "token":
		err = cmdToken(os.Args[2:])
	case "audit-verify":
		err = cmdAuditVerify(os.Args[2:])
	case "bench":
		err = cmdBench(ctx, log, os.Args[2:])
	case "serve":
		err = cmdServe(ctx, log, os.Args[2:])
	case "version":
		fmt.Println(server.Version)
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage: certkb <command> [flags]
  migrate                         create/upgrade the schema
  seed [--knowledge dir] [--osv Go|path|https-url] [--mirror vuln.db]
                                  migrate + curated Markdown (+ OSV, + NVD/KEV/EPSS mirror)
  ingest md <dir|file>... [--prune]
  ingest osv <zip|dir|file> [--mirror vuln.db]
  ingest mirror <vuln.db>         NVD+KEV+EPSS mirror from pipeline/
  embed [--batch 64]              backfill embeddings for the configured model
  lint <dir|file>...              validate Markdown without writing
  search <query> [filters]        same pipeline as kb_search
  get <id> [--section N]
  lookup --id X | --ecosystem E --package P [--version V]
  pack <request.json | ->         same as kb_context_pack
  stats | stale
  delete <id>...
  token new --name N --max-tlp amber [--expires YYYY-MM-DD]
  audit-verify <audit.jsonl>
  bench <query> [-n 200]
  serve --transport stdio|http [--addr 127.0.0.1:8080] [--tokens f] [--audit f]
env: CERTKB_DSN (sqlite:./certkb.db | postgres://...), CERTKB_EMBED_URL, CERTKB_EMBED_MODEL, CERTKB_EMBED_KEY, CERTKB_AUDIT`)
}

func dsn() string {
	if v := os.Getenv("CERTKB_DSN"); v != "" {
		return v
	}
	return "sqlite:./certkb.db"
}

func openStore(readOnly bool) (store.Store, error) { return store.Open(dsn(), readOnly) }

func embedder() (kb.Embedder, error) {
	return embed.FromConfig(os.Getenv("CERTKB_EMBED_URL"), os.Getenv("CERTKB_EMBED_MODEL"), os.Getenv("CERTKB_EMBED_KEY"))
}

func cmdMigrate(ctx context.Context) error {
	st, err := openStore(false)
	if err != nil {
		return err
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		return err
	}
	s, err := st.Stats(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("schema v%d on %s\n", s.SchemaVer, s.Backend)
	return nil
}

func cmdIngest(ctx context.Context, log *slog.Logger, args []string) error {
	if len(args) < 2 {
		return errors.New("ingest md|osv|mirror <path>...")
	}
	kind := args[0]
	fs := flag.NewFlagSet("ingest", flag.ExitOnError)
	prune := fs.Bool("prune", false, "md: delete curated docs no longer present in the given roots")
	mirror := fs.String("mirror", "", "osv: pipeline mirror DB to join KEV flags")
	paths, rest := splitArgs(args[1:])
	fs.Parse(rest)
	st, err := openStore(false)
	if err != nil {
		return err
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		return err
	}
	var items []store.Item
	var withdrawn []string
	switch kind {
	case "md":
		var probs []ingest.Problem
		items, probs, err = ingest.Markdown(paths)
		if err != nil {
			return err
		}
		nErr := 0
		for _, p := range probs {
			fmt.Fprintln(os.Stderr, p)
			if p.Error {
				nErr++
			}
		}
		if nErr > 0 {
			return fmt.Errorf("%d file(s) rejected; nothing written", nErr)
		}
	case "osv":
		recs, err := ingest.LoadOSV(paths[0])
		if err != nil {
			return err
		}
		opt := ingest.OSVOptions{}
		if *mirror != "" {
			md, err := ingest.Mirror(ctx, *mirror)
			if err != nil {
				return fmt.Errorf("mirror: %w", err)
			}
			opt.KEV, opt.Scores = md.KEV, md.Scores
		}
		items, withdrawn = ingest.OSV(recs, opt)
		fmt.Fprintf(os.Stderr, "osv: %d records -> %d docs, %d withdrawn/merged\n", len(recs), len(items), len(withdrawn))
	case "mirror":
		md, err := ingest.Mirror(ctx, paths[0])
		if err != nil {
			return err
		}
		items = md.Items
	default:
		return fmt.Errorf("unknown source %q", kind)
	}
	start := time.Now()
	var total store.Counts
	for i := 0; i < len(items); i += 500 { // bounded transactions
		j := min(i+500, len(items))
		c, err := st.UpsertMany(ctx, items[i:j])
		if err != nil {
			return err
		}
		total.Added += c.Added
		total.Updated += c.Updated
		total.Unchanged += c.Unchanged
	}
	deleted := 0
	if len(withdrawn) > 0 {
		if deleted, err = st.Delete(ctx, withdrawn...); err != nil {
			return err
		}
	}
	if kind == "md" && *prune {
		keep := map[string]bool{}
		for _, it := range items {
			keep[it.Doc.ID] = true
		}
		ids, err := st.ListIDs(ctx)
		if err != nil {
			return err
		}
		var gone []string
		for _, id := range ids { // feed-backed docs are managed by their own ingesters
			if !keep[id] && !strings.HasPrefix(id, "cve:") && !strings.HasPrefix(id, "osv:") {
				gone = append(gone, id)
			}
		}
		n, err := st.Delete(ctx, gone...)
		if err != nil {
			return err
		}
		deleted += n
	}
	fmt.Printf("%s: added %d, updated %d, unchanged %d, deleted %d (%s)\n", kind, total.Added, total.Updated, total.Unchanged, deleted, time.Since(start).Round(time.Millisecond))
	if e, _ := embedder(); e != nil && total.Added+total.Updated > 0 {
		fmt.Fprintln(os.Stderr, "embedder configured: run `certkb embed` to index new chunks")
	}
	return nil
}

// cmdSeed fills an empty (or stale) database in one step: schema, curated
// Markdown, then optionally the NVD/KEV/EPSS mirror and an OSV export. Every
// step is idempotent, so re-running it is the update path too.
func cmdSeed(ctx context.Context, log *slog.Logger, args []string) error {
	fs := flag.NewFlagSet("seed", flag.ExitOnError)
	knowledge := fs.String("knowledge", "", "curated Markdown root (default /srv/certkb/knowledge in the image, else ./knowledge)")
	osv := fs.String("osv", "", "OSV export: ecosystem name (e.g. Go, PyPI, npm), local zip/dir, or https URL")
	mirror := fs.String("mirror", "", "pipeline mirror DB (vuln.db): ingest NVD/KEV/EPSS and join it into OSV")
	fs.Parse(args)
	if fs.NArg() > 0 {
		return fmt.Errorf("seed: unexpected argument %q", fs.Arg(0))
	}
	dir := *knowledge
	if dir == "" {
		dir = "./knowledge"
		if st, err := os.Stat("/srv/certkb/knowledge"); err == nil && st.IsDir() {
			dir = "/srv/certkb/knowledge"
		}
	}
	if err := cmdMigrate(ctx); err != nil {
		return err
	}
	if err := cmdIngest(ctx, log, []string{"md", dir}); err != nil {
		return err
	}
	if *mirror != "" {
		if err := cmdIngest(ctx, log, []string{"mirror", *mirror}); err != nil {
			return err
		}
	}
	if *osv != "" {
		src, cleanup, err := resolveOSV(ctx, *osv)
		if err != nil {
			return err
		}
		defer cleanup()
		a := []string{"osv", src}
		if *mirror != "" {
			a = append(a, "--mirror", *mirror)
		}
		if err := cmdIngest(ctx, log, a); err != nil {
			return err
		}
	}
	return cmdStats(ctx)
}

// resolveOSV turns an ecosystem name or https URL into a local zip path. Local
// paths are returned unchanged.
func resolveOSV(ctx context.Context, v string) (string, func(), error) {
	nop := func() {}
	if _, err := os.Stat(v); err == nil {
		return v, nop, nil
	}
	url := v
	switch {
	case strings.HasPrefix(v, "https://"):
	case strings.HasPrefix(v, "http://"):
		return "", nop, errors.New("seed: --osv URL must use https")
	case osvEcosystem.MatchString(v):
		url = "https://osv-vulnerabilities.storage.googleapis.com/" + v + "/all.zip"
	default:
		return "", nop, fmt.Errorf("seed: --osv %q is not a file, an ecosystem name or an https URL", v)
	}
	f, err := os.CreateTemp("", "osv-*.zip")
	if err != nil {
		return "", nop, err
	}
	cleanup := func() { f.Close(); os.Remove(f.Name()) }
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		cleanup()
		return "", nop, err
	}
	fmt.Fprintf(os.Stderr, "seed: downloading %s\n", url)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		cleanup()
		return "", nop, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		cleanup()
		return "", nop, fmt.Errorf("seed: GET %s: %s", url, resp.Status)
	}
	const maxOSV = 2 << 30 // 2 GiB; the largest ecosystems are a few hundred MB
	n, err := io.Copy(f, io.LimitReader(resp.Body, maxOSV+1))
	if err == nil && n > maxOSV {
		err = fmt.Errorf("seed: %s exceeds %d bytes", url, int64(maxOSV))
	}
	if err == nil {
		err = f.Close()
	}
	if err != nil {
		cleanup()
		return "", nop, err
	}
	fmt.Fprintf(os.Stderr, "seed: downloaded %.1f MB\n", float64(n)/1e6)
	return f.Name(), cleanup, nil
}

var osvEcosystem = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9.-]{0,40}$`)

// splitArgs separates positional paths from flags so flags may follow paths.
func splitArgs(args []string) (paths, flags []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") && !isBoolFlag(a) {
				flags = append(flags, args[i+1])
				i++
			}
			continue
		}
		paths = append(paths, a)
	}
	return
}

func isBoolFlag(a string) bool {
	switch strings.TrimLeft(a, "-") {
	case "prune", "kev-only", "json", "internet-facing", "snippets", "structured":
		return true
	}
	return false
}

func cmdEmbed(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("embed", flag.ExitOnError)
	batch := fs.Int("batch", 64, "chunks per request")
	fs.Parse(args)
	e, err := embedder()
	if err != nil {
		return err
	}
	if e == nil {
		return errors.New("set CERTKB_EMBED_URL (and CERTKB_EMBED_MODEL)")
	}
	st, err := openStore(false)
	if err != nil {
		return err
	}
	defer st.Close()
	total := 0
	for {
		chunks, err := st.ChunksMissingEmbedding(ctx, e.Model(), *batch)
		if err != nil {
			return err
		}
		if len(chunks) == 0 {
			break
		}
		texts := make([]string, len(chunks))
		ids := make([]string, len(chunks))
		for i, c := range chunks {
			texts[i], ids[i] = c.Body, c.ID
		}
		vecs, err := e.Embed(ctx, texts)
		if err != nil {
			return err
		}
		if err := st.SetEmbeddings(ctx, e.Model(), ids, vecs); err != nil {
			return err
		}
		total += len(chunks)
	}
	fmt.Printf("embedded %d chunks with %s\n", total, e.Model())
	return nil
}

type searchFlags struct {
	fs                                                   *flag.FlagSet
	kinds, lang, osf, domain, phase, eco, framework, pkg *string
	minSev, sortBy                                       *string
	kevOnly, snippets, asJSON                            *bool
	budget, maxRes                                       *int
}

func newSearchFlags(name string) *searchFlags {
	f := &searchFlags{fs: flag.NewFlagSet(name, flag.ExitOnError)}
	f.kinds = f.fs.String("kind", "", "comma list")
	f.lang = f.fs.String("language", "", "comma list")
	f.osf = f.fs.String("os", "", "comma list")
	f.domain = f.fs.String("domain", "", "comma list")
	f.phase = f.fs.String("phase", "", "comma list")
	f.eco = f.fs.String("ecosystem", "", "comma list")
	f.framework = f.fs.String("framework", "", "comma list")
	f.pkg = f.fs.String("package", "", "comma list")
	f.minSev = f.fs.String("min-severity", "", "")
	f.sortBy = f.fs.String("sort", "", "relevance|priority")
	f.kevOnly = f.fs.Bool("kev-only", false, "")
	f.snippets = f.fs.Bool("snippets", false, "")
	f.asJSON = f.fs.Bool("json", false, "")
	f.budget = f.fs.Int("budget", 0, "token budget")
	f.maxRes = f.fs.Int("max", 0, "max results")
	return f
}

func list(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func (f *searchFlags) query() server.SearchIn {
	in := server.SearchIn{Filters: server.Filters{Kinds: list(*f.kinds), Language: list(*f.lang), OS: list(*f.osf), Domain: list(*f.domain),
		Phase: list(*f.phase), Ecosystem: list(*f.eco), Framework: list(*f.framework), Package: list(*f.pkg),
		MinSeverity: *f.minSev, KEVOnly: *f.kevOnly}, TokenBudget: *f.budget, MaxResults: *f.maxRes, Sort: *f.sortBy}
	if *f.snippets {
		in.Detail = "snippets"
	}
	return in
}

// localClient wires a server to an in-memory MCP client so CLI commands go
// through exactly the code path agents use (validation, rendering, audit).
func localClient(ctx context.Context, log *slog.Logger) (*mcp.ClientSession, func(), error) {
	st, err := openStore(true)
	if err != nil {
		return nil, nil, err
	}
	e, err := embedder()
	if err != nil {
		return nil, nil, err
	}
	al, err := audit.Open(os.Getenv("CERTKB_AUDIT"), "redacted")
	if err != nil {
		return nil, nil, err
	}
	quiet := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	srv := server.New(st, kb.NewRetriever(st, e, quiet), al, quiet,
		server.Config{DefaultPrincipal: "cli:" + os.Getenv("USER"), DefaultMaxTLP: 4, Transport: "cli"}).MCP()
	ct, stt := mcp.NewInMemoryTransports()
	if _, err := srv.Connect(ctx, stt, nil); err != nil {
		return nil, nil, err
	}
	cl := mcp.NewClient(&mcp.Implementation{Name: "certkb-cli", Version: server.Version}, nil)
	cs, err := cl.Connect(ctx, ct, nil)
	if err != nil {
		return nil, nil, err
	}
	return cs, func() { cs.Close(); al.Close(); st.Close() }, nil
}

func callPrint(ctx context.Context, cs *mcp.ClientSession, tool string, args any) error {
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		return err
	}
	for _, c := range res.Content {
		if t, ok := c.(*mcp.TextContent); ok {
			fmt.Println(t.Text)
		}
	}
	if res.IsError {
		return errors.New("tool returned an error")
	}
	return nil
}

func cmdSearch(ctx context.Context, log *slog.Logger, args []string) error {
	f := newSearchFlags("search")
	q, rest := splitArgs(args)
	f.fs.Parse(rest)
	in := f.query()
	in.Query = strings.Join(q, " ")
	cs, done, err := localClient(ctx, log)
	if err != nil {
		return err
	}
	defer done()
	return callPrint(ctx, cs, "kb_search", in)
}

func cmdGet(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("get", flag.ExitOnError)
	sec := fs.Int("section", -1, "")
	maxT := fs.Int("max-tokens", 0, "")
	ids, rest := splitArgs(args)
	fs.Parse(rest)
	if len(ids) != 1 {
		return errors.New("get <id>")
	}
	in := server.GetIn{ID: ids[0], MaxTokens: *maxT}
	if *sec >= 0 {
		in.Section = sec
	}
	cs, done, err := localClient(ctx, nil)
	if err != nil {
		return err
	}
	defer done()
	return callPrint(ctx, cs, "kb_get", in)
}

func cmdLookup(ctx context.Context, log *slog.Logger, args []string) error {
	fs := flag.NewFlagSet("lookup", flag.ExitOnError)
	id := fs.String("id", "", "")
	eco := fs.String("ecosystem", "", "")
	pkg := fs.String("package", "", "")
	ver := fs.String("version", "", "")
	inet := fs.Bool("internet-facing", false, "")
	fs.Parse(args)
	cs, done, err := localClient(ctx, log)
	if err != nil {
		return err
	}
	defer done()
	return callPrint(ctx, cs, "cve_lookup", server.CVEIn{ID: *id, Ecosystem: *eco, Package: *pkg, Version: *ver, InternetFacing: *inet})
}

func cmdPack(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("pack <request.json | ->")
	}
	var raw []byte
	var err error
	if args[0] == "-" {
		raw, err = io.ReadAll(os.Stdin)
	} else {
		raw, err = os.ReadFile(args[0])
	}
	if err != nil {
		return err
	}
	var in map[string]any
	if err := json.Unmarshal(raw, &in); err != nil {
		return err
	}
	cs, done, err := localClient(ctx, nil)
	if err != nil {
		return err
	}
	defer done()
	return callPrint(ctx, cs, "kb_context_pack", in)
}

func cmdStats(ctx context.Context) error {
	st, err := openStore(true)
	if err != nil {
		return err
	}
	defer st.Close()
	s, err := st.Stats(ctx)
	if err != nil {
		return err
	}
	b, _ := json.MarshalIndent(s, "", "  ")
	fmt.Println(string(b))
	return nil
}

func cmdStale(ctx context.Context) error {
	st, err := openStore(true)
	if err != nil {
		return err
	}
	defer st.Close()
	docs, err := st.StaleDocs(ctx, time.Now())
	if err != nil {
		return err
	}
	for _, d := range docs {
		fmt.Printf("%s\t%s\t%s\n", d.ReviewBy[:10], d.ID, d.Title)
	}
	fmt.Fprintf(os.Stderr, "%d stale\n", len(docs))
	return nil
}

func cmdLint(args []string) error {
	items, probs, err := ingest.Markdown(args)
	if err != nil {
		return err
	}
	nErr := 0
	for _, p := range probs {
		fmt.Println(p)
		if p.Error {
			nErr++
		}
	}
	chunks := 0
	for _, it := range items {
		chunks += len(it.Chunks)
	}
	fmt.Printf("%d docs, %d chunks, %d errors, %d warnings\n", len(items), chunks, nErr, len(probs)-nErr)
	if nErr > 0 {
		return errors.New("lint failed")
	}
	return nil
}

func cmdDelete(ctx context.Context, ids []string) error {
	st, err := openStore(false)
	if err != nil {
		return err
	}
	defer st.Close()
	n, err := st.Delete(ctx, ids...)
	fmt.Printf("deleted %d\n", n)
	return err
}

func cmdToken(args []string) error {
	if len(args) == 0 || args[0] != "new" {
		return errors.New("token new --name N --max-tlp clear|green|amber|amber+strict|red [--expires YYYY-MM-DD]")
	}
	fs := flag.NewFlagSet("token", flag.ExitOnError)
	name := fs.String("name", "", "principal name (person or agent)")
	tlp := fs.String("max-tlp", "green", "")
	exp := fs.String("expires", "", "")
	fs.Parse(args[1:])
	if *name == "" {
		return errors.New("--name required")
	}
	if _, ok := kb.TLPRank(*tlp); !ok {
		return fmt.Errorf("bad --max-tlp %q", *tlp)
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	tok := "ckb_" + base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(tok))
	entry, _ := json.Marshal(server.TokenEntry{Name: *name, SHA256: hex.EncodeToString(sum[:]), MaxTLP: *tlp, Expires: *exp})
	fmt.Fprintln(os.Stderr, "token (shown once; give it to the user, do not store it):")
	fmt.Fprintln(os.Stderr, tok)
	fmt.Fprintln(os.Stderr, "add this entry to the tokens file:")
	fmt.Println(string(entry))
	return nil
}

func cmdAuditVerify(args []string) error {
	if len(args) != 1 {
		return errors.New("audit-verify <file>")
	}
	n, bad, err := audit.Verify(args[0])
	if err != nil {
		return fmt.Errorf("%d records read; first bad line %d: %w", n, bad, err)
	}
	fmt.Printf("%d records, chain intact\n", n)
	return nil
}

func cmdBench(ctx context.Context, log *slog.Logger, args []string) error {
	f := newSearchFlags("bench")
	n := f.fs.Int("n", 200, "iterations")
	q, rest := splitArgs(args)
	f.fs.Parse(rest)
	st, err := openStore(true)
	if err != nil {
		return err
	}
	defer st.Close()
	e, err := embedder()
	if err != nil {
		return err
	}
	r := kb.NewRetriever(st, e, log)
	in := f.query()
	flt := kb.Filter{Kinds: in.Filters.Kinds, MinSeverity: in.Filters.MinSeverity, MaxTLP: 4, Facets: map[string][]string{}}
	for k, v := range map[string][]string{"language": in.Filters.Language, "os": in.Filters.OS, "domain": in.Filters.Domain, "phase": in.Filters.Phase, "ecosystem": in.Filters.Ecosystem} {
		if len(v) > 0 {
			flt.Facets[k] = v
		}
	}
	var lat []time.Duration
	for i := 0; i < *n; i++ {
		t := time.Now()
		if _, err := r.Search(ctx, kb.Query{Text: strings.Join(q, " "), Filter: flt}); err != nil {
			return err
		}
		lat = append(lat, time.Since(t))
	}
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	pct := func(p float64) time.Duration { return lat[int(p*float64(len(lat)-1))] }
	fmt.Printf("n=%d p50=%s p95=%s p99=%s max=%s\n", *n, pct(.5).Round(time.Microsecond), pct(.95).Round(time.Microsecond), pct(.99).Round(time.Microsecond), lat[len(lat)-1].Round(time.Microsecond))
	return nil
}

func cmdServe(ctx context.Context, log *slog.Logger, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	transport := fs.String("transport", "stdio", "stdio|http")
	addr := fs.String("addr", "127.0.0.1:8080", "http listen address")
	tokensPath := fs.String("tokens", "", "http: tokens file (required)")
	auditPath := fs.String("audit", os.Getenv("CERTKB_AUDIT"), "audit JSONL path (- = stderr)")
	queryMode := fs.String("audit-query", "redacted", "redacted|hash|none")
	maxTLP := fs.String("max-tlp", "amber", "stdio: clearance of the local user")
	principal := fs.String("principal", os.Getenv("USER"), "stdio: principal name for the audit log")
	structured := fs.Bool("structured", false, "also send structuredContent (larger responses)")
	tlsCert := fs.String("tls-cert", "", "")
	tlsKey := fs.String("tls-key", "", "")
	fs.Parse(args)

	st, err := openStore(true)
	if err != nil {
		return err
	}
	defer st.Close()
	if err := st.Ping(ctx); err != nil {
		return fmt.Errorf("database: %w", err)
	}
	e, err := embedder()
	if err != nil {
		return err
	}
	if *auditPath == "" {
		return errors.New("--audit (or CERTKB_AUDIT) is required: every served chunk is logged")
	}
	al, err := audit.Open(*auditPath, audit.QueryMode(*queryMode))
	if err != nil {
		return err
	}
	defer al.Close()
	tlp, ok := kb.TLPRank(*maxTLP)
	if !ok {
		return fmt.Errorf("bad --max-tlp %q", *maxTLP)
	}
	s := server.New(st, kb.NewRetriever(st, e, log), al, log,
		server.Config{DefaultPrincipal: *principal, DefaultMaxTLP: tlp, Structured: *structured, Transport: *transport})
	m := s.MCP()
	switch *transport {
	case "stdio":
		log.Info("serving", "transport", "stdio", "db", redactDSN(dsn()), "embedder", e != nil)
		return m.Run(ctx, &mcp.StdioTransport{})
	case "http":
		if *tokensPath == "" {
			return errors.New("http transport requires --tokens")
		}
		tokens, err := server.LoadTokens(*tokensPath)
		if err != nil {
			return err
		}
		hs := &http.Server{Addr: *addr, Handler: s.HTTPHandler(m, tokens), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 2 * time.Minute}
		go func() {
			<-ctx.Done()
			sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			hs.Shutdown(sctx)
		}()
		log.Info("serving", "transport", "http", "addr", *addr, "tls", *tlsCert != "", "db", redactDSN(dsn()), "embedder", e != nil, "tokens", len(tokens))
		if !strings.HasPrefix(*addr, "127.0.0.1") && !strings.HasPrefix(*addr, "localhost") && *tlsCert == "" {
			log.Warn("listening beyond localhost without TLS; put a TLS reverse proxy in front")
		}
		if *tlsCert != "" {
			err = hs.ListenAndServeTLS(*tlsCert, *tlsKey)
		} else {
			err = hs.ListenAndServe()
		}
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
	return fmt.Errorf("unknown transport %q", *transport)
}

func redactDSN(d string) string {
	if i := strings.Index(d, "@"); i > 0 {
		if j := strings.Index(d, "://"); j > 0 {
			return d[:j+3] + "***" + d[i:]
		}
	}
	return d
}
