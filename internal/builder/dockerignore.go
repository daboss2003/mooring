package builder

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
	"time"
)

// The most of a .dockerignore the matcher takes on. Docker has none of these limits: past one the file is an
// *ignoreLimitError, so the repository's file (attacker-controlled in a fork's PR preview) can't hold Mooring's
// memory or time, whose unit caps the memory of Caddy, its child, too. A compiled pattern costs ~175 bytes per
// byte of it, and up to 4x that while compiling; matching a path costs up to ~10 ns per byte of the path per
// byte of the pattern. A Unicode class (\pL, \PN, …) is ~650 ranges: 64 KiB of \pL cost ~366 MiB kept, so a
// pattern with one is past the limits too; every other escape or class costs no more than a plain pattern.
const (
	maxIgnorePatterns   = 1000            // patterns: lines that are not blank or a comment
	maxIgnorePatternLen = 1024            // bytes in one pattern
	maxIgnoreBytes      = 64 << 10        // bytes of all the patterns
	maxIgnoreCache      = 8 << 20         // bytes of the directory results kept while matching (dirCost each)
	maxIgnoreTime       = 6 * time.Second // within the deploy's 10 s for the whole served-files check
)

// ignoreTime is how long keptBy applies an ignore file: maxIgnoreTime. A var for tests.
var ignoreTime = maxIgnoreTime

const unicodeClassWhy = `a pattern uses a Unicode class (\p or \P)`

// dirCost is what one kept directory result is counted as against maxIgnoreCache, on top of one byte per pattern:
// the map entry and the slice.
const dirCost = 128

// ignoreLimitError is a .dockerignore past one of the limits: why says which, as the end of a sentence about it.
type ignoreLimitError struct{ why string }

func (e *ignoreLimitError) Error() string { return "the .dockerignore can't be checked: " + e.why }

var errIgnoreWork = &ignoreLimitError{why: "applying it to the repository's files takes too much work"}

// dockerignore decides which paths of a build context a .dockerignore keeps out, the way BuildKit does when
// it sends the context: the file is read as moby/patternmatcher's ignorefile.ReadAll reads it, each pattern
// is compiled as patternmatcher compiles it, a path is matched with its parent directory's results
// (MatchesUsingParentResults), and an excluded directory is not entered unless an exception names a path
// under it (tonistiigi/fsutil's walk). Paths are slash-separated and relative to the context root.
type dockerignore struct {
	patterns   []*ignorePattern
	exclusions bool // some pattern is an exception (!)
	// prefixExceptions: no exception has a wildcard once a trailing /** and then a trailing /* are cut off
	// (fsutil's patternWithoutTrailingGlob), so an excluded directory is skipped whole unless an exception
	// names a path under it.
	// Intentional: as in fsutil this also skips for `!dir/*/**`, so dir/a/x stays out although the
	// exception matches it.
	prefixExceptions bool
	dirs             map[string]ignoreDir
	cached           int       // what dirs is counted as against maxIgnoreCache
	deadline         time.Time // past it excluded is errIgnoreWork; zero: no time limit
	scratch          []bool    // the results of a file, which nothing reads
}

// ignoreDir is a directory's result: skipped (the walk never enters it) or the per-pattern results its
// children start from.
type ignoreDir struct {
	skipped bool
	matched []bool
}

type ignoreMatch int

const (
	exactMatch ignoreMatch = iota
	prefixMatch
	suffixMatch
	regexpMatch
)

type ignorePattern struct {
	cleaned   string
	exclusion bool
	kind      ignoreMatch
	re        *regexp.Regexp
	err       error // from compiling the pattern, returned at its first use as patternmatcher does
}

// errBadIgnorePattern is a pattern Docker refuses.
var errBadIgnorePattern = errors.New("syntax error in .dockerignore pattern")

// parseDockerignore reads b as Docker reads a .dockerignore. A file Docker refuses (a line over bufio's 64 KiB
// token, a lone "!", a pattern path.Match refuses) is an error. So is one past maxIgnorePatterns,
// maxIgnorePatternLen or maxIgnoreBytes, or with a Unicode class (an *ignoreLimitError): reading stops at the
// pattern that passes one, before any pattern is compiled.
func parseDockerignore(b []byte) (*dockerignore, error) {
	var raw []string
	total := 0
	sc := bufio.NewScanner(bytes.NewReader(b))
	first := true
	for sc.Scan() {
		line := sc.Bytes()
		if first {
			line = bytes.TrimPrefix(line, []byte{0xEF, 0xBB, 0xBF})
			first = false
		}
		p := string(line)
		// Intentional: a comment is a line whose first byte is '#', before any trimming, as in Docker.
		if strings.HasPrefix(p, "#") {
			continue
		}
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		invert := p[0] == '!'
		if invert {
			p = strings.TrimSpace(p[1:])
		}
		if p != "" {
			p = path.Clean(p)
			if len(p) > 1 && p[0] == '/' {
				p = p[1:]
			}
		}
		total += len(p)
		switch {
		case len(raw) == maxIgnorePatterns:
			return nil, &ignoreLimitError{why: fmt.Sprintf("it has more than %d patterns", maxIgnorePatterns)}
		case len(p) > maxIgnorePatternLen:
			return nil, &ignoreLimitError{why: fmt.Sprintf("a pattern is longer than %d bytes", maxIgnorePatternLen)}
		case total > maxIgnoreBytes:
			return nil, &ignoreLimitError{why: fmt.Sprintf("its patterns come to more than %d bytes", maxIgnoreBytes)}
		case unicodeClass(p):
			return nil, &ignoreLimitError{why: unicodeClassWhy}
		}
		if invert {
			p = "!" + p
		}
		raw = append(raw, p)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	d := &dockerignore{prefixExceptions: true, dirs: map[string]ignoreDir{}}
	for _, p := range raw {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		p = path.Clean(p)
		ip := &ignorePattern{}
		if p[0] == '!' {
			if len(p) == 1 {
				return nil, errBadIgnorePattern
			}
			ip.exclusion = true
			p = p[1:]
			d.exclusions = true
		}
		if _, err := path.Match(p, "."); err != nil {
			return nil, errBadIgnorePattern
		}
		ip.cleaned = p
		ip.compile()
		if ip.exclusion && strings.ContainsAny(withoutTrailingGlob(p), `*[]?^\`) {
			d.prefixExceptions = false
		}
		d.patterns = append(d.patterns, ip)
	}
	d.scratch = make([]bool, len(d.patterns))
	return d, nil
}

// unicodeClass reports whether compile would put a Unicode class in p's regular expression: a \p or \P escape,
// read as compile reads escapes (a backslash and the rune after it), in brackets or not.
func unicodeClass(p string) bool {
	for i := 0; i < len(p); i++ {
		if p[i] == '\\' {
			i++
			if i < len(p) && (p[i] == 'p' || p[i] == 'P') {
				return true
			}
		}
	}
	return false
}

// compile turns the pattern into a match, as patternmatcher's Pattern.compile does (its quirks included:
// a leading ** is a suffix match, a trailing ** a prefix match).
func (p *ignorePattern) compile() {
	var re strings.Builder
	re.WriteByte('^')
	kind := exactMatch
	rs := []rune(p.cleaned)
	for i, n := 0, 0; i < len(rs); n++ {
		ch := rs[i]
		i++
		switch {
		case ch == '*' && i < len(rs) && rs[i] == '*':
			i++
			if i < len(rs) && rs[i] == '/' {
				i++
			}
			if i == len(rs) {
				if kind == exactMatch {
					kind = prefixMatch
				} else {
					re.WriteString(".*")
					kind = regexpMatch
				}
			} else {
				re.WriteString("(.*/)?")
				kind = regexpMatch
			}
			if n == 0 {
				kind = suffixMatch
			}
		case ch == '*':
			re.WriteString("[^/]*")
			kind = regexpMatch
		case ch == '?':
			re.WriteString("[^/]")
			kind = regexpMatch
		case strings.ContainsRune(".+()|{}$", ch):
			re.WriteByte('\\')
			re.WriteRune(ch)
		case ch == '\\':
			re.WriteByte('\\')
			if i < len(rs) {
				re.WriteRune(rs[i])
				i++
				kind = regexpMatch
			}
		case ch == '[' || ch == ']':
			re.WriteRune(ch)
			kind = regexpMatch
		default:
			re.WriteRune(ch)
		}
	}
	p.kind = kind
	if kind == regexpMatch {
		re.WriteByte('$')
		p.re, p.err = regexp.Compile(re.String())
	}
}

func (p *ignorePattern) match(rel string) (bool, error) {
	switch p.kind {
	case exactMatch:
		return rel == p.cleaned, nil
	case prefixMatch:
		return strings.HasPrefix(rel, p.cleaned[:len(p.cleaned)-2]), nil
	case suffixMatch:
		suffix := p.cleaned[2:]
		if strings.HasSuffix(rel, suffix) {
			return true, nil
		}
		return suffix != "" && suffix[0] == '/' && rel == suffix[1:], nil
	default:
		if p.err != nil {
			return false, errBadIgnorePattern
		}
		return p.re.MatchString(rel), nil
	}
}

// matches is patternmatcher's MatchesUsingParentResults: whether rel is excluded, with the per-pattern results
// its children start from written to results (len(d.patterns)). parent is nil for a path at the context root.
// Past d.deadline it is errIgnoreWork.
func (d *dockerignore) matches(rel string, parent, results []bool) (bool, error) {
	if d.overTime() {
		return false, errIgnoreWork
	}
	matched := false
	for i, p := range d.patterns {
		m := parent != nil && parent[i]
		if !m {
			if p.exclusion != matched {
				results[i] = false
				continue
			}
			// A regular expression can take ~10 ms on a long path; the others take well under a microsecond.
			if p.kind == regexpMatch && d.overTime() {
				return false, errIgnoreWork
			}
			var err error
			if m, err = p.match(rel); err != nil {
				return false, err
			}
		}
		results[i] = m
		if m {
			matched = !p.exclusion
		}
	}
	return matched, nil
}

func (d *dockerignore) overTime() bool {
	return !d.deadline.IsZero() && time.Now().After(d.deadline)
}

// excluded reports whether the file rel is left out of the build context: one of its directories is never
// entered, or the file itself matches. Past maxIgnoreCache of directory results, or d.deadline, it is
// errIgnoreWork.
func (d *dockerignore) excluded(rel string) (bool, error) {
	var parent []bool
	for i := 0; i < len(rel); i++ {
		if rel[i] != '/' {
			continue
		}
		dir := rel[:i]
		r, ok := d.dirs[dir]
		if !ok {
			if d.cached += len(d.patterns) + dirCost; d.cached > maxIgnoreCache {
				return false, errIgnoreWork
			}
			results := make([]bool, len(d.patterns))
			m, err := d.matches(dir, parent, results)
			if err != nil {
				return false, err
			}
			r = ignoreDir{skipped: m && d.skipsDir(dir), matched: results}
			d.dirs[dir] = r
		}
		if r.skipped {
			return true, nil
		}
		parent = r.matched
	}
	return d.matches(rel, parent, d.scratch)
}

// skipsDir reports whether the walk leaves out the whole of the excluded directory dir.
func (d *dockerignore) skipsDir(dir string) bool {
	if !d.prefixExceptions {
		return false
	}
	if !d.exclusions {
		return true
	}
	for _, p := range d.patterns {
		if p.exclusion && strings.HasPrefix(withoutTrailingGlob(p.cleaned)+"/", dir+"/") {
			return false
		}
	}
	return true
}

// withoutTrailingGlob is p without a trailing /**, then without a trailing /* (fsutil's
// patternWithoutTrailingGlob).
func withoutTrailingGlob(p string) string {
	p = strings.TrimSuffix(p, "/**")
	return strings.TrimSuffix(p, "/*")
}
