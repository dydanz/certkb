// SPDX-License-Identifier: AGPL-3.0-or-later

package kb

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// Stack describes the system under work. Every field is optional.
type Stack struct {
	Languages  []string `json:"languages,omitempty" jsonschema:"e.g. go, python"`
	OS         []string `json:"os,omitempty" jsonschema:"e.g. linux, container, kubernetes"`
	Frameworks []string `json:"frameworks,omitempty" jsonschema:"e.g. net/http, gin, grpc"`
	Ecosystems []string `json:"ecosystems,omitempty" jsonschema:"package ecosystems, e.g. go, npm, pypi"`
	Packages   []string `json:"packages,omitempty" jsonschema:"module or package names, e.g. golang.org/x/net, github.com/gin-gonic/gin"`
}

type PackRequest struct {
	Task        string
	Phase       string
	Stack       Stack
	Domains     []string
	TokenBudget int
	MinSeverity string
	MaxTLP      int
}

type PackSection struct {
	Kind   string `json:"kind"`
	Budget int    `json:"token_budget"`
	*Result
}

type Pack struct {
	Phase     string        `json:"phase"`
	Sections  []PackSection `json:"sections"`
	Budget    int           `json:"token_budget"`
	Used      int           `json:"tokens_used"`
	Next      string        `json:"next"`
	LatencyMS int64         `json:"latency_ms"`
}

type share struct {
	kinds []string
	pct   int
}

func (s share) Kinds() []string { return s.kinds }
func (s share) Pct() int        { return s.pct }

// PhaseProfiles decide which kinds of knowledge a phase needs and how the
// token budget is split. Unused budget rolls into the next slice.
var PhaseProfiles = map[string][]share{
	"recon":       {{[]string{KindVACheck}, 35}, {[]string{KindCVE}, 30}, {[]string{KindHardening, KindStandard}, 25}, {[]string{KindCodingRule}, 10}},
	"triage":      {{[]string{KindPlaybook}, 45}, {[]string{KindCVE}, 30}, {[]string{KindVACheck}, 15}, {[]string{KindHardening, KindStandard}, 10}},
	"containment": {{[]string{KindPlaybook}, 60}, {[]string{KindHardening, KindStandard}, 25}, {[]string{KindCVE}, 15}},
	"eradication": {{[]string{KindPlaybook}, 45}, {[]string{KindCVE}, 30}, {[]string{KindHardening, KindStandard}, 25}},
	"remediation": {{[]string{KindCVE}, 35}, {[]string{KindCodingRule}, 30}, {[]string{KindHardening, KindStandard}, 35}},
	"coding":      {{[]string{KindCodingRule}, 60}, {[]string{KindCVE}, 25}, {[]string{KindStandard, KindHardening}, 15}},
	"review":      {{[]string{KindCodingRule}, 45}, {[]string{KindStandard, KindHardening}, 30}, {[]string{KindCVE}, 25}},
}

// ContextPack assembles a phase-shaped, budgeted bundle of cards for a task.
func (r *Retriever) ContextPack(ctx context.Context, req PackRequest) (*Pack, error) {
	start := time.Now()
	prof, ok := PhaseProfiles[req.Phase]
	if !ok {
		return nil, fmt.Errorf("unknown phase %q", req.Phase)
	}
	if req.TokenBudget <= 0 {
		req.TokenBudget = 2400
	}
	if req.TokenBudget > MaxBudget {
		req.TokenBudget = MaxBudget
	}
	stackTerms := strings.Join(append(append(append([]string{}, req.Stack.Languages...), req.Stack.Frameworks...), req.Stack.Packages...), " ")
	pack := &Pack{Phase: req.Phase, Budget: req.TokenBudget}
	carry := 0
	for _, s := range prof {
		budget := req.TokenBudget*s.pct/100 + carry
		f := Filter{Kinds: s.kinds, Facets: map[string][]string{}, MaxTLP: req.MaxTLP}
		put := func(k string, v []string) {
			var n []string
			for _, x := range v {
				if x = NormFacet(x); x != "" {
					n = append(n, x)
				}
			}
			if len(n) > 0 {
				f.Facets[k] = n
			}
		}
		isCVE := len(s.kinds) == 1 && s.kinds[0] == KindCVE
		text := req.Task + " " + stackTerms
		if isCVE {
			// CVEs are matched by what is deployed, not by the task wording.
			var eco []string
			for _, e := range req.Stack.Ecosystems {
				eco = append(eco, NormEcosystem(e))
			}
			if len(eco) == 0 {
				eco = EcosystemsForLanguages(req.Stack.Languages) // python -> pypi, java -> maven
			}
			switch {
			case len(eco) > 0:
				put(FacetEcosystem, eco)
			case len(req.Stack.Packages) == 0:
				// Only languages with no package ecosystem (c, shell): without
				// packages there is nothing to match, so match nothing rather
				// than every advisory in the KB.
				put(FacetEcosystem, req.Stack.Languages)
			}
			if len(req.Stack.Packages) > 0 {
				put(FacetPackage, req.Stack.Packages)
				text = strings.Join(req.Stack.Packages, " ") + " " + strings.Join(req.Domains, " ")
			}
			// Without named packages the CVE slice would be every Go advisory,
			// so default to high+. Named packages are exact: show all their
			// advisories, rated or not (Go vulndb records carry no severity).
			f.MinSeverity = req.MinSeverity
			if f.MinSeverity == "" && len(req.Stack.Packages) == 0 {
				f.MinSeverity = "high"
			}
		} else {
			put(FacetLanguage, req.Stack.Languages)
			put(FacetOS, req.Stack.OS)
			put(FacetFramework, req.Stack.Frameworks)
			// Phase is a hard filter only for procedural kinds (a containment
			// playbook is wrong during recon). Rules and baselines apply in
			// every phase; there the phase only ranks.
			if phaseScoped(s.kinds) {
				put(FacetPhase, []string{req.Phase})
			} else {
				text += " " + req.Phase
			}
			text += " " + strings.Join(req.Domains, " ")
			// domains filter curated docs only; many CVEs carry no CWE, so for
			// them the domain is a ranking hint (in text), not a filter
			put(FacetDomain, req.Domains)
		}
		if len(f.Facets) == 0 {
			f.Facets = nil
		}
		q := Query{Text: text, Filter: f, TokenBudget: budget, MaxResults: 6}
		if isCVE {
			q.Sort = "priority" // what to fix first, not what matches the wording
		}
		res, err := r.Search(ctx, q)
		if err != nil {
			return nil, err
		}
		carry = budget - res.Used
		if carry < 0 {
			carry = 0
		}
		pack.Used += res.Used
		pack.Sections = append(pack.Sections, PackSection{Kind: strings.Join(s.kinds, "+"), Budget: budget, Result: res})
	}
	pack.Next = "fetch a card with kb_get {id, section}; use cve_lookup for affected versions and fixes"
	pack.LatencyMS = time.Since(start).Milliseconds()
	return pack, nil
}

func phaseScoped(kinds []string) bool {
	for _, k := range kinds {
		if k != KindPlaybook && k != KindVACheck {
			return false
		}
	}
	return true
}
