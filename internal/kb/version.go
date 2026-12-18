// SPDX-License-Identifier: AGPL-3.0-or-later

package kb

import (
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// Version schemes. OSV ranges of type ECOSYSTEM use the ecosystem's own
// ordering; comparing them as semver gives silent false negatives (a
// vulnerable 4.2rc1 reported as safe), which is the dangerous direction.
const (
	SchemeSemver = "semver" // Go, npm, crates.io, NuGet, Hex, Pub, Packagist, ...
	SchemePEP440 = "pep440" // PyPI
	SchemeMaven  = "maven"
	SchemeGem    = "rubygems"
	SchemeDpkg   = "dpkg" // Debian, Ubuntu
	SchemeRPM    = "rpm"  // Red Hat, Rocky, AlmaLinux, SUSE, openSUSE, ...
	SchemeAPK    = "apk"  // Alpine, Wolfi, Chainguard
)

// VersionScheme returns the ordering used for an OSV ecosystem name
// (any case, with or without a ":release" suffix).
func VersionScheme(eco string) string {
	switch NormEcosystem(eco) {
	case "pypi":
		return SchemePEP440
	case "maven":
		return SchemeMaven
	case "rubygems":
		return SchemeGem
	case "debian", "ubuntu":
		return SchemeDpkg
	case "red hat", "rocky linux", "almalinux", "suse", "opensuse", "mageia", "openeuler", "azure linux", "photon os":
		return SchemeRPM
	case "alpine", "wolfi", "chainguard", "alpaquita", "bellsoft hardened containers":
		return SchemeAPK
	}
	return SchemeSemver
}

// CompareVersionsIn compares a and b under the ecosystem's scheme. ok is false
// when either version cannot be parsed reliably: callers must then treat the
// result as unknown, never as "not affected".
func CompareVersionsIn(eco, a, b string) (c int, ok bool) {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a == "" || b == "" {
		return 0, false
	}
	switch VersionScheme(eco) {
	case SchemePEP440:
		pa, oka := parsePEP440(a)
		pb, okb := parsePEP440(b)
		if !oka || !okb {
			return 0, false
		}
		return comparePEP440(pa, pb), true
	case SchemeMaven:
		return compareMaven(a, b), true
	case SchemeGem:
		if !gemRe.MatchString(a) || !gemRe.MatchString(b) {
			return 0, false
		}
		return compareGem(a, b), true
	case SchemeDpkg:
		return compareDpkg(a, b)
	case SchemeRPM:
		return compareRPM(a, b), true
	case SchemeAPK:
		return compareAPK(a, b)
	}
	if !semverish(a) || !semverish(b) {
		return 0, false
	}
	return CompareVersions(a, b), true
}

func sign(x int) int {
	switch {
	case x < 0:
		return -1
	case x > 0:
		return 1
	}
	return 0
}

func cmpInt(a, b int) int { return sign(a - b) }

// cmpDigits compares two digit strings of any length numerically.
func cmpDigits(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		return cmpInt(len(a), len(b))
	}
	return strings.Compare(a, b)
}

// ---------------------------------------------------------------- semver

var semverRe = regexp.MustCompile(`^v?\d+(\.\d+)*(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)

func semverish(v string) bool { return semverRe.MatchString(v) }

// ---------------------------------------------------------------- PEP 440

var pep440Re = regexp.MustCompile(`(?i)^v?(?:(\d+)!)?(\d+(?:\.\d+)*)` +
	`(?:[-_.]?(a|b|c|rc|alpha|beta|pre|preview)[-_.]?(\d+)?)?` +
	`(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d+)?)?` +
	`(?:[-_.]?(dev)[-_.]?(\d+)?)?` +
	`(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?$`)

type pep440 struct {
	epoch   int
	release []string // digit strings, trailing zeros trimmed
	pre     [2]int   // phase (0 a, 1 b, 2 rc), number; phase -9 = none-with-dev, 9 = none
	post    int      // -1 = none
	dev     int      // big = none
	local   string
}

const pepNone = 1 << 30

func parsePEP440(v string) (pep440, bool) {
	m := pep440Re.FindStringSubmatch(v)
	if m == nil {
		return pep440{}, false
	}
	atoi := func(s string) int { n, _ := strconv.Atoi(s); return n }
	p := pep440{epoch: atoi(m[1]), post: -1, dev: pepNone, local: strings.ToLower(m[10])}
	rel := strings.Split(m[2], ".")
	for len(rel) > 1 && strings.TrimLeft(rel[len(rel)-1], "0") == "" {
		rel = rel[:len(rel)-1]
	}
	p.release = rel
	switch {
	case m[5] != "":
		p.post = atoi(m[5])
	case m[6] != "":
		p.post = atoi(m[7])
	}
	if m[8] != "" {
		p.dev = atoi(m[9])
	}
	switch strings.ToLower(m[3]) {
	case "a", "alpha":
		p.pre = [2]int{0, atoi(m[4])}
	case "b", "beta":
		p.pre = [2]int{1, atoi(m[4])}
	case "c", "rc", "pre", "preview":
		p.pre = [2]int{2, atoi(m[4])}
	default:
		if p.post < 0 && p.dev != pepNone {
			p.pre = [2]int{-9, 0} // 1.0.dev0 sorts before 1.0a0
		} else {
			p.pre = [2]int{9, 0}
		}
	}
	return p, true
}

func comparePEP440(a, b pep440) int {
	if c := cmpInt(a.epoch, b.epoch); c != 0 {
		return c
	}
	for i := 0; i < len(a.release) || i < len(b.release); i++ {
		x, y := "0", "0"
		if i < len(a.release) {
			x = a.release[i]
		}
		if i < len(b.release) {
			y = b.release[i]
		}
		if c := cmpDigits(x, y); c != 0 {
			return c
		}
	}
	if c := cmpInt(a.pre[0], b.pre[0]); c != 0 {
		return c
	}
	if c := cmpInt(a.pre[1], b.pre[1]); c != 0 {
		return c
	}
	if c := cmpInt(a.post, b.post); c != 0 {
		return c
	}
	if c := cmpInt(a.dev, b.dev); c != 0 {
		return c
	}
	switch {
	case a.local == b.local:
		return 0
	case a.local == "":
		return -1
	case b.local == "":
		return 1
	}
	return strings.Compare(a.local, b.local)
}

// ---------------------------------------------------------------- Maven

type mvnTok struct {
	num   string // digits, or "" for a qualifier
	qual  string
	isNum bool
}

var mvnQual = map[string]int{"alpha": 0, "beta": 1, "milestone": 2, "rc": 3, "snapshot": 4, "": 5, "sp": 6}

func mavenTokens(v string) []mvnTok {
	v = strings.ToLower(v)
	var out []mvnTok
	var cur strings.Builder
	curNum := false
	flush := func() {
		s := cur.String()
		cur.Reset()
		if curNum {
			out = append(out, mvnTok{num: s, isNum: true})
			return
		}
		switch s {
		case "a":
			s = "alpha"
		case "b":
			s = "beta"
		case "m":
			s = "milestone"
		case "cr":
			s = "rc"
		case "ga", "final", "release":
			s = ""
		}
		out = append(out, mvnTok{qual: s})
	}
	for i, r := range v {
		isD := unicode.IsDigit(r)
		if r == '.' || r == '-' || r == '_' {
			if cur.Len() > 0 {
				flush()
			}
			continue
		}
		if cur.Len() > 0 && isD != curNum && i > 0 {
			flush()
		}
		curNum = isD
		cur.WriteRune(r)
	}
	if cur.Len() > 0 {
		flush()
	}
	return out
}

func qualRank(q string) (int, string) {
	if r, ok := mvnQual[q]; ok {
		return r, ""
	}
	return 7, q // unknown qualifiers sort after known ones, lexically
}

func cmpMvnTok(a, b *mvnTok) int {
	null := mvnTok{qual: ""}
	if a == nil {
		a = &null
	}
	if b == nil {
		b = &null
	}
	switch {
	case a.isNum && b.isNum:
		return cmpDigits(a.num, b.num)
	case a.isNum: // number vs qualifier: a release segment beats any qualifier
		if b == &null && strings.TrimLeft(a.num, "0") == "" {
			return 0
		}
		return 1
	case b.isNum:
		if a == &null && strings.TrimLeft(b.num, "0") == "" {
			return 0
		}
		return -1
	}
	ra, sa := qualRank(a.qual)
	rb, sb := qualRank(b.qual)
	if ra != rb {
		return cmpInt(ra, rb)
	}
	return strings.Compare(sa, sb)
}

func compareMaven(a, b string) int {
	ta, tb := mavenTokens(a), mavenTokens(b)
	for i := 0; i < len(ta) || i < len(tb); i++ {
		var x, y *mvnTok
		if i < len(ta) {
			x = &ta[i]
		}
		if i < len(tb) {
			y = &tb[i]
		}
		if c := cmpMvnTok(x, y); c != 0 {
			return c
		}
	}
	return 0
}

// ---------------------------------------------------------------- RubyGems

var gemRe = regexp.MustCompile(`^[0-9]+(\.[0-9a-zA-Z]+)*(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)
var gemSegRe = regexp.MustCompile(`[0-9]+|[a-zA-Z]+`)

func gemSegments(v string) []string {
	v = strings.ReplaceAll(v, "-", ".pre.")
	segs := gemSegRe.FindAllString(v, -1)
	// canonical form: drop trailing zero segments before the first letter run
	firstAlpha := len(segs)
	for i, s := range segs {
		if !unicode.IsDigit(rune(s[0])) {
			firstAlpha = i
			break
		}
	}
	head, tail := segs[:firstAlpha], segs[firstAlpha:]
	for len(head) > 1 && strings.TrimLeft(head[len(head)-1], "0") == "" {
		head = head[:len(head)-1]
	}
	return append(append([]string{}, head...), tail...)
}

func compareGem(a, b string) int {
	sa, sb := gemSegments(a), gemSegments(b)
	for i := 0; i < len(sa) || i < len(sb); i++ {
		x, y := "0", "0"
		if i < len(sa) {
			x = sa[i]
		}
		if i < len(sb) {
			y = sb[i]
		}
		xd, yd := unicode.IsDigit(rune(x[0])), unicode.IsDigit(rune(y[0]))
		var c int
		switch {
		case xd && yd:
			c = cmpDigits(x, y)
		case xd: // letters mark a prerelease: lower than any number
			c = 1
		case yd:
			c = -1
		default:
			c = strings.Compare(x, y)
		}
		if c != 0 {
			return c
		}
	}
	return 0
}

// ---------------------------------------------------------------- dpkg

func splitEVR(v string) (epoch, ver, rel string) {
	if i := strings.IndexByte(v, ':'); i >= 0 {
		epoch, v = v[:i], v[i+1:]
	}
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		return epoch, v[:i], v[i+1:]
	}
	return epoch, v, ""
}

var digitsRe = regexp.MustCompile(`^[0-9]*$`)

func compareDpkg(a, b string) (int, bool) {
	ea, va, ra := splitEVR(a)
	eb, vb, rb := splitEVR(b)
	if !digitsRe.MatchString(ea) || !digitsRe.MatchString(eb) || va == "" || vb == "" || !unicode.IsDigit(rune(va[0])) || !unicode.IsDigit(rune(vb[0])) {
		return 0, false
	}
	if c := cmpDigits(nz0(ea), nz0(eb)); c != 0 {
		return c, true
	}
	if c := verrevcmp(va, vb); c != 0 {
		return c, true
	}
	return verrevcmp(ra, rb), true
}

func nz0(s string) string {
	if s == "" {
		return "0"
	}
	return s
}

func dpkgOrder(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return 0
	case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
		return int(c)
	case c == '~':
		return -1
	case c != 0:
		return int(c) + 256
	}
	return 0
}

// verrevcmp is dpkg's lib/dpkg/version.c algorithm.
func verrevcmp(a, b string) int {
	i, j := 0, 0
	at := func(s string, k int) byte {
		if k < len(s) {
			return s[k]
		}
		return 0
	}
	isDigit := func(c byte) bool { return c >= '0' && c <= '9' }
	for i < len(a) || j < len(b) {
		first := 0
		for (i < len(a) && !isDigit(a[i])) || (j < len(b) && !isDigit(b[j])) {
			ac, bc := dpkgOrder(at(a, i)), dpkgOrder(at(b, j))
			if ac != bc {
				return sign(ac - bc)
			}
			i++
			j++
		}
		for at(a, i) == '0' {
			i++
		}
		for at(b, j) == '0' {
			j++
		}
		for isDigit(at(a, i)) && isDigit(at(b, j)) {
			if first == 0 {
				first = int(a[i]) - int(b[j])
			}
			i++
			j++
		}
		if isDigit(at(a, i)) {
			return 1
		}
		if isDigit(at(b, j)) {
			return -1
		}
		if first != 0 {
			return sign(first)
		}
	}
	return 0
}

// ---------------------------------------------------------------- RPM

func compareRPM(a, b string) int {
	ea, va, ra := splitEVR(a)
	eb, vb, rb := splitEVR(b)
	if c := cmpDigits(nz0(ea), nz0(eb)); c != 0 {
		return c
	}
	if c := rpmvercmp(va, vb); c != 0 {
		return c
	}
	if ra == "" || rb == "" { // a missing release matches any release
		return 0
	}
	return rpmvercmp(ra, rb)
}

// rpmvercmp follows rpm's rpmio/rpmvercmp.c, including ~ (sorts before
// anything) and ^ (sorts after the base version, before a longer one).
func rpmvercmp(a, b string) int {
	if a == b {
		return 0
	}
	isAlnum := func(c byte) bool {
		return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
	}
	isDigit := func(c byte) bool { return c >= '0' && c <= '9' }
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for i < len(a) && !isAlnum(a[i]) && a[i] != '~' && a[i] != '^' {
			i++
		}
		for j < len(b) && !isAlnum(b[j]) && b[j] != '~' && b[j] != '^' {
			j++
		}
		ai, bj := i < len(a), j < len(b)
		if (ai && a[i] == '~') || (bj && b[j] == '~') {
			if !ai || a[i] != '~' {
				return 1
			}
			if !bj || b[j] != '~' {
				return -1
			}
			i++
			j++
			continue
		}
		if (ai && a[i] == '^') || (bj && b[j] == '^') {
			if !ai {
				return -1
			}
			if !bj {
				return 1
			}
			if a[i] != '^' {
				return 1
			}
			if b[j] != '^' {
				return -1
			}
			i++
			j++
			continue
		}
		if !ai || !bj {
			break
		}
		si, sj := i, j
		num := isDigit(a[i])
		if num {
			for i < len(a) && isDigit(a[i]) {
				i++
			}
			for j < len(b) && isDigit(b[j]) {
				j++
			}
		} else {
			for i < len(a) && isAlnum(a[i]) && !isDigit(a[i]) {
				i++
			}
			for j < len(b) && isAlnum(b[j]) && !isDigit(b[j]) {
				j++
			}
		}
		x, y := a[si:i], b[sj:j]
		if y == "" { // segments of different types
			if num {
				return 1
			}
			return -1
		}
		if num {
			if c := cmpDigits(x, y); c != 0 {
				return c
			}
		} else if c := strings.Compare(x, y); c != 0 {
			return c
		}
	}
	ai, bj := i < len(a), j < len(b)
	switch {
	case !ai && !bj:
		return 0
	case !ai:
		return -1
	}
	return 1
}

// ---------------------------------------------------------------- apk

var apkRe = regexp.MustCompile(`^(\d+(?:\.\d+)*)([a-z]?)((?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)\d*)*)(?:-r(\d+))?$`)
var apkSufRe = regexp.MustCompile(`_(alpha|beta|pre|rc|cvs|svn|git|hg|p)(\d*)`)
var apkSufRank = map[string]int{"alpha": -4, "beta": -3, "pre": -2, "rc": -1, "cvs": 1, "svn": 2, "git": 3, "hg": 4, "p": 5}

func compareAPK(a, b string) (int, bool) {
	ma, mb := apkRe.FindStringSubmatch(a), apkRe.FindStringSubmatch(b)
	if ma == nil || mb == nil {
		return 0, false
	}
	na, nb := strings.Split(ma[1], "."), strings.Split(mb[1], ".")
	for i := 0; i < len(na) || i < len(nb); i++ {
		x, y := "0", "0"
		if i < len(na) {
			x = na[i]
		}
		if i < len(nb) {
			y = nb[i]
		}
		if c := cmpDigits(x, y); c != 0 {
			return c, true
		}
	}
	if c := strings.Compare(ma[2], mb[2]); c != 0 {
		return c, true
	}
	sa, sb := apkSufRe.FindAllStringSubmatch(ma[3], -1), apkSufRe.FindAllStringSubmatch(mb[3], -1)
	for i := 0; i < len(sa) || i < len(sb); i++ {
		ra, rb, xa, xb := 0, 0, "0", "0"
		if i < len(sa) {
			ra, xa = apkSufRank[sa[i][1]], nz0(sa[i][2])
		}
		if i < len(sb) {
			rb, xb = apkSufRank[sb[i][1]], nz0(sb[i][2])
		}
		if c := cmpInt(ra, rb); c != 0 {
			return c, true
		}
		if c := cmpDigits(xa, xb); c != 0 {
			return c, true
		}
	}
	return cmpDigits(nz0(ma[4]), nz0(mb[4])), true
}

// ---------------------------------------------------------------- matching

// Match is the outcome of checking a version against an advisory range.
type Match int

const (
	MatchNo    Match = iota // version is outside the range
	MatchYes                // version is inside the range
	MatchMaybe              // version or range bound could not be compared: check by hand
)

// Match checks version v against the range under the range's ecosystem
// scheme. Unparseable versions give MatchMaybe, never MatchNo.
func (a Affected) Match(v string) Match {
	v = strings.TrimSpace(v)
	if v == "" {
		return MatchYes
	}
	if a.Introduced != "" && a.Introduced == a.LastAffected && a.Fixed == "" { // one listed version
		if strings.EqualFold(v, a.Introduced) {
			return MatchYes
		}
		if c, ok := CompareVersionsIn(a.Ecosystem, v, a.Introduced); ok && c == 0 {
			return MatchYes
		}
		return MatchNo
	}
	maybe := false
	cmp := func(x, y string) (int, bool) {
		c, ok := CompareVersionsIn(a.Ecosystem, x, y)
		if !ok {
			maybe = true
		}
		return c, ok
	}
	if a.Introduced != "" && a.Introduced != "0" {
		if c, ok := cmp(v, a.Introduced); ok && c < 0 {
			return MatchNo
		}
	}
	if a.Fixed != "" {
		if c, ok := cmp(v, a.Fixed); ok && c >= 0 {
			return MatchNo
		}
	}
	if a.LastAffected != "" {
		if c, ok := cmp(v, a.LastAffected); ok && c > 0 {
			return MatchNo
		}
	}
	if maybe {
		return MatchMaybe
	}
	return MatchYes
}
