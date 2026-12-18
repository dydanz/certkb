// SPDX-License-Identifier: AGPL-3.0-or-later

package kb

import "testing"

// Each row is a strictly increasing sequence under that ecosystem's rules.
func TestVersionOrderingPerEcosystem(t *testing.T) {
	seqs := []struct {
		eco string
		vs  []string
	}{
		{"go", []string{"v0.16.9", "v0.17.0-rc.1", "v0.17.0", "v0.17.1", "v1.0.0"}},
		{"npm", []string{"1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.1", "1.10.0"}},
		{"PyPI", []string{"1.0.dev0", "1.0a1", "1.0a2.dev1", "1.0a2", "1.0b1", "1.0rc1", "1.0", "1.0.post1.dev0", "1.0.post1", "1.0.1", "1.1", "1!0.1"}},
		{"pypi", []string{"4.1.9", "4.2a1", "4.2b1", "4.2rc1", "4.2", "4.2.1", "4.2.15"}},
		{"Maven", []string{"1.0-alpha-1", "1.0-beta-1", "1.0-M1", "1.0-RC1", "1.0-SNAPSHOT", "1.0", "1.0-sp1", "1.0.1", "1.1", "2.0"}},
		{"RubyGems", []string{"1.0.a", "1.0.b1", "1.0.rc1", "1.0", "1.0.1", "1.1", "2.0"}},
		{"Debian:12", []string{"1.0~rc1-1", "1.0-1", "1.0-1+deb12u1", "1.0-2", "1.0.1-1", "1:0.1-1"}},
		{"Ubuntu:22.04:LTS", []string{"2.9.4+dfsg1-3", "2.9.13+dfsg-1ubuntu0.3", "2.9.14+dfsg-1"}},
		{"Red Hat", []string{"1.0~rc1-1.el9", "1.0-1.el9", "1.0-1.el9_2.1", "1.0^git1-1.el9", "1.0.1-1.el9", "1:0.9-1.el9"}},
		{"Alpine:v3.19", []string{"1.0_alpha1-r0", "1.0_rc1-r0", "1.0-r0", "1.0-r1", "1.0_p1-r0", "1.0a-r0", "1.0.1-r0"}},
		{"crates.io", []string{"0.10.40", "0.10.48", "0.10.60", "1.0.0"}},
	}
	for _, s := range seqs {
		for i := 0; i+1 < len(s.vs); i++ {
			a, b := s.vs[i], s.vs[i+1]
			if c, ok := CompareVersionsIn(s.eco, a, b); !ok || c >= 0 {
				t.Errorf("%s: want %s < %s, got %d ok=%v", s.eco, a, b, c, ok)
			}
			if c, ok := CompareVersionsIn(s.eco, b, a); !ok || c <= 0 {
				t.Errorf("%s: want %s > %s, got %d ok=%v", s.eco, b, a, c, ok)
			}
		}
	}
}

func TestVersionEquivalence(t *testing.T) {
	eq := [][3]string{
		{"pypi", "1.0", "1.0.0"}, {"pypi", "1.0RC1", "1.0rc1"}, {"pypi", "1.0-1", "1.0.post1"}, {"pypi", "v2.1", "2.1"},
		{"maven", "1.0", "1.0.0"}, {"maven", "1.0-final", "1.0"}, {"maven", "1.0-ga", "1"},
		{"rubygems", "1.0", "1.0.0"}, {"debian", "0:1.0-1", "1.0-1"}, {"red hat", "1.0", "1.0-5.el9"},
	}
	for _, e := range eq {
		if c, ok := CompareVersionsIn(e[0], e[1], e[2]); !ok || c != 0 {
			t.Errorf("%s: want %s == %s, got %d ok=%v", e[0], e[1], e[2], c, ok)
		}
	}
}

func TestUnparseableIsMaybeNeverSafe(t *testing.T) {
	for _, c := range []struct{ eco, v string }{
		{"pypi", "not-a-version"}, {"go", "master"}, {"npm", "latest"}, {"alpine", "weird~1"}, {"debian", "abc"},
	} {
		a := Affected{Ecosystem: c.eco, Package: "p", Introduced: "0", Fixed: "2.0"}
		if got := a.Match(c.v); got != MatchMaybe {
			t.Errorf("%s %q: want MatchMaybe, got %d", c.eco, c.v, got)
		}
		if !a.Affects(c.v) {
			t.Errorf("%s %q: unparseable version reported not affected", c.eco, c.v)
		}
	}
}

func TestMatchRanges(t *testing.T) {
	dj := Affected{Ecosystem: "pypi", Package: "django", Introduced: "4.2a1", Fixed: "4.2.1"}
	for v, want := range map[string]Match{"4.1.9": MatchNo, "4.2a1": MatchYes, "4.2rc1": MatchYes, "4.2": MatchYes, "4.2.0": MatchYes, "4.2.1": MatchNo, "5.0": MatchNo} {
		if got := dj.Match(v); got != want {
			t.Errorf("django %s: want %d got %d", v, want, got)
		}
	}
	// one explicitly listed version (malicious-package reports)
	mal := Affected{Ecosystem: "npm", Package: "evil", Introduced: "1.0.3", LastAffected: "1.0.3"}
	if mal.Match("1.0.3") != MatchYes || mal.Match("1.0.2") != MatchNo || mal.Match("1.0.4") != MatchNo {
		t.Error("exact version row")
	}
	// no range data: every version affected
	if (Affected{Ecosystem: "pypi", Package: "x"}).Match("9.9") != MatchYes {
		t.Error("unbounded row")
	}
}

func TestEcosystemMapping(t *testing.T) {
	if got := EcosystemsForLanguages([]string{"Python", "typescript", "javascript", "c", "go"}); len(got) != 3 || got[0] != "pypi" || got[1] != "npm" || got[2] != "go" {
		t.Errorf("EcosystemsForLanguages = %v", got)
	}
	for in, want := range map[string]string{"PyPI": "pypi", "python": "pypi", "Debian:12": "debian", "cargo": "crates.io", "Red Hat:enterprise_linux:9": "red hat", "rhel": "red hat", "Go": "go"} {
		if got := NormEcosystem(in); got != want {
			t.Errorf("NormEcosystem(%q) = %q want %q", in, got, want)
		}
	}
	if got := LanguagesForEcosystem("npm"); len(got) != 2 {
		t.Errorf("LanguagesForEcosystem(npm) = %v", got)
	}
	if NormPackage("PyPI", "Foo_Bar.baz") != "foo-bar-baz" || NormPackage("go", "golang.org/x/Net") != "golang.org/x/net" {
		t.Error("NormPackage")
	}
}
