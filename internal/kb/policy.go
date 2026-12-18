// SPDX-License-Identifier: AGPL-3.0-or-later

package kb

import (
	"strconv"
	"strings"
)

// PriorityInput mirrors pipeline/common.py priority(); keep the two in step
// (knowledge/policy/severity-and-sla.md is the source of truth).
type PriorityInput struct {
	InKEV            bool
	ForensicTriage   string // KEV forensicTriage: Yes|No
	Ransomware       string // KEV knownRansomwareCampaignUse: Known|Unknown
	InternetFacing   bool
	SSVCDecision     string // Act|Attend|Track*|Track (local)
	SSVCExploitation string // active|public_poc|none
	CVSS             float64
	EPSSPercentile   float64
}

// Priority returns (P0..P4, SLA days). First matching rule wins.
func Priority(in PriorityInput) (string, int) {
	switch {
	case in.InKEV && in.InternetFacing && (in.ForensicTriage == "Yes" || in.Ransomware == "Known"):
		return "P0", 7
	case in.InKEV || in.SSVCDecision == "Act" || in.SSVCExploitation == "active":
		return "P1", 14
	case in.SSVCDecision == "Attend" || in.CVSS >= 9.0 || in.EPSSPercentile >= 0.95:
		return "P2", 30
	case in.CVSS >= 7.0 || in.SSVCDecision == "Track*" || in.SSVCExploitation == "public_poc":
		return "P3", 90
	}
	return "P4", 180
}

// SeverityFromCVSS maps a CVSS base score to a qualitative rating.
func SeverityFromCVSS(s float64) string {
	switch {
	case s >= 9.0:
		return "critical"
	case s >= 7.0:
		return "high"
	case s >= 4.0:
		return "medium"
	case s > 0:
		return "low"
	}
	return ""
}

// CWEDomains gives CVEs a domain facet so "domain: auth" also finds CVEs.
// Small on purpose: only CWEs common in advisories.
var CWEDomains = map[string][]string{
	"CWE-287": {"auth"}, "CWE-288": {"auth"}, "CWE-290": {"auth"}, "CWE-294": {"auth"}, "CWE-306": {"auth"},
	"CWE-307": {"auth"}, "CWE-384": {"auth"}, "CWE-521": {"auth"}, "CWE-613": {"auth"}, "CWE-620": {"auth"},
	"CWE-639": {"auth"}, "CWE-285": {"auth"}, "CWE-862": {"auth"}, "CWE-863": {"auth"}, "CWE-269": {"auth"},
	"CWE-295": {"crypto", "network"}, "CWE-297": {"crypto", "network"}, "CWE-310": {"crypto"}, "CWE-326": {"crypto"},
	"CWE-327": {"crypto"}, "CWE-328": {"crypto"}, "CWE-330": {"crypto"}, "CWE-338": {"crypto"}, "CWE-347": {"crypto"},
	"CWE-208": {"crypto"}, "CWE-203": {"crypto"},
	"CWE-78": {"injection"}, "CWE-77": {"injection"}, "CWE-89": {"injection"}, "CWE-94": {"injection"},
	"CWE-79": {"injection", "web"}, "CWE-917": {"injection"}, "CWE-1336": {"injection"}, "CWE-113": {"injection", "web"},
	"CWE-22": {"web"}, "CWE-23": {"web"}, "CWE-352": {"web"}, "CWE-601": {"web"}, "CWE-918": {"network", "web"},
	"CWE-444": {"network", "web"}, "CWE-400": {"network"}, "CWE-770": {"network"}, "CWE-674": {"network"},
	"CWE-835": {"network"}, "CWE-1333": {"network"}, "CWE-409": {"network"},
	"CWE-119": {"memory"}, "CWE-120": {"memory"}, "CWE-125": {"memory"}, "CWE-787": {"memory"}, "CWE-416": {"memory"},
	"CWE-476": {"memory"}, "CWE-190": {"memory"}, "CWE-129": {"memory"},
	"CWE-200": {"secrets"}, "CWE-532": {"secrets", "logging"}, "CWE-798": {"secrets"}, "CWE-312": {"secrets"},
	"CWE-117": {"logging"}, "CWE-502": {"injection"}, "CWE-1321": {"injection"},
}

// CompareVersions compares dotted versions with an optional leading "v" and
// a pre-release suffix (semver ordering for the common cases). Returns -1, 0, 1.
func CompareVersions(a, b string) int {
	a, b = strings.TrimPrefix(strings.TrimSpace(a), "v"), strings.TrimPrefix(strings.TrimSpace(b), "v")
	ap, apre := splitPre(a)
	bp, bpre := splitPre(b)
	as, bs := strings.Split(ap, "."), strings.Split(bp, ".")
	for i := 0; i < len(as) || i < len(bs); i++ {
		var x, y string
		if i < len(as) {
			x = as[i]
		}
		if i < len(bs) {
			y = bs[i]
		}
		if c := cmpPart(x, y); c != 0 {
			return c
		}
	}
	switch {
	case apre == bpre:
		return 0
	case apre == "":
		return 1 // release > pre-release
	case bpre == "":
		return -1
	}
	return cmpPre(apre, bpre)
}

func splitPre(v string) (string, string) {
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	if i := strings.IndexByte(v, '-'); i >= 0 {
		return v[:i], v[i+1:]
	}
	return v, ""
}

func cmpPart(x, y string) int {
	if x == "" {
		x = "0"
	}
	if y == "" {
		y = "0"
	}
	xi, ex := strconv.Atoi(x)
	yi, ey := strconv.Atoi(y)
	if ex == nil && ey == nil {
		switch {
		case xi < yi:
			return -1
		case xi > yi:
			return 1
		}
		return 0
	}
	return strings.Compare(x, y)
}

func cmpPre(a, b string) int {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		if c := cmpPart(as[i], bs[i]); c != 0 {
			return c
		}
	}
	switch {
	case len(as) < len(bs):
		return -1
	case len(as) > len(bs):
		return 1
	}
	return 0
}

// Affects reports whether version v falls in the range a.
// introduced "0" or "" means from the beginning.
func (a Affected) Affects(v string) bool {
	if v == "" {
		return true
	}
	if a.Introduced != "" && a.Introduced != "0" && CompareVersions(v, a.Introduced) < 0 {
		return false
	}
	if a.Fixed != "" && CompareVersions(v, a.Fixed) >= 0 {
		return false
	}
	if a.LastAffected != "" && CompareVersions(v, a.LastAffected) > 0 {
		return false
	}
	return true
}
