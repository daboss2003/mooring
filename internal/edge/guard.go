package edge

import (
	"fmt"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The edge path guard: on every guarded app route the edge answers 404, before the app, for
// requests whose path names a file that should never be served from a web root (hidden files and
// folders except /.well-known/, database dumps and backups, editor leftovers, private key names and
// Mooring/compose definition files).

// GuardPattern is the guard's regular expression (RE2), matched case-insensitively against the
// path Caddy cleans (decoded, dot segments resolved, slashes merged). The first alternative is any
// hidden segment; /.well-known/ is exempted by a separate `not` matcher, never by this pattern.
const GuardPattern = `(?i)(?:[/\\]\.|\.(?:sql(?:\.(?:gz|bz2|xz|zst|zip|7z))?|dump|bak|backup|old|orig|swp|swo|sqlite3?|db)(?:[/;\x00]|$)|[^/~]~(?:[/;\x00]|$)|[/\\](?:mooring|(?:docker-)?compose)[^/]*\.ya?ml(?:[/;\x00]|$)|[/\\]id_(?:rsa|dsa|ecdsa|ed25519)(?:[/;\x00]|$))`

// GuardTraversalPattern is the guard's second regular expression (RE2), matched case-insensitively
// against the request target as sent ({http.request.uri}: percent-encoding kept, "\" always shown as
// %5C, then the query). It matches two kinds of target:
//   - one not in origin form (not starting with "/"; the asterisk "*" alone excepted): Go parses
//     an HTTP/1.1 "GET x:dump.sql" with an empty path, which no path matcher sees, the proxy sends
//     "GET dump.sql" on, and a redirect copies the target into its Location ("GET x:.evil.example/"
//     to https://<host>.evil.example/). Over HTTP/2 Caddy 2.11.9 resets a stream whose :path is not
//     in origin form; Caddy 2.6.2 and 2.7.6 take it, and this pattern answers it;
//   - in the path part, any ".." segment (ended by "/", "\", ";", the query or the end), a "." segment
//     followed by ";" or "\", a segment that starts with ";" (only parameters), or a "." segment after
//     a "\" that ends the path or a "/". Caddy reads ";" and "\" as part of a name, while a backend
//     that drops ";" parameters (Tomcat, Jetty) or splits at "\" resolves a dot segment or drops an
//     empty one, so /.well-known/..;/.env, /.well-known/;/../.env and /.well-known/%5c/../.env would
//     reach /.env past every exemption. Every such escape needs a ".." segment as sent; browsers and
//     HTTP clients resolve ".." before sending, so the rule refuses every one (owner decision).
//
// It has no exemption: under /.well-known/, allow entries, path_guard: false, on every host, for an
// allowlisted dashboard peer and a blocked address, and in every document Render emits (the boot floor
// and an edge without app routes included).
//
// Intentional: the target as sent, not the cleaned path path_regexp compares. Cleaning drops a
// ".;" segment that a ".." follows (/.well-known/.;/../.env is /.well-known/.env to Caddy), and
// the backend still reads it as "." and serves /.env.
//
// Intentional: "*" passes. Go's server answers "OPTIONS *" itself over HTTP/1.1 and HTTP/2 before
// any route; over HTTP/3 it reaches the routes and goes on as before. "*" names no file.
const GuardTraversalPattern = `(?i)^(?:[^/*]|\*.|[^?]*(?:[/\\]|%2f|%5c)(?:(?:\.|%2e){1,2}(?:[;\\]|%3b|%5c)|;|%3b|(?:\.|%2e){2}(?:[/?]|%2f|$))|[^?]*(?:\\|%5c)(?:\.|%2e){1,2}(?:[/?]|%2f|$))`

// The access-log marker of a guard answer: a top-level field of Caddy's access log line, written by
// the log_append handler, which Caddy has since 2.8.0. Only the edge writes it; a response header of
// the same name lands under resp_headers and never counts.
const (
	GuardLogField = "mooring_guard"
	GuardLogValue = "1"
)

// GuardLogMinCaddy is the oldest Caddy with the log_append handler. Rendering it into an older
// Caddy's document fails the whole /load, so BaseConfig.GuardLog is set only for a running Caddy at
// least this new.
var GuardLogMinCaddy = Version{Major: 2, Minor: 8, Patch: 0}

var (
	guardRe          = regexp.MustCompile(GuardPattern)
	guardTraversalRe = regexp.MustCompile(GuardTraversalPattern)
)

// guardExempt is the path set the guard never answers for: the /.well-known/ tree (ACME, security.txt,
// app manifests), compared like any path matcher (decoded, cleaned, case-insensitive).
var guardExempt = []string{"/.well-known", "/.well-known/*"}

const (
	maxGuardAllow      = 32
	maxGuardAllowBytes = 256
	// guardAllowRefused are the bytes an allow entry may not hold: "%" switches Caddy's path matcher
	// to escaped-space matching, "{" "}" are request-time placeholders, "?" "[" "]" "\" are glob syntax,
	// ";" and "," are read as separators by some backends.
	guardAllowRefused = `%{}?[]\;,`
)

// ValidateGuardAllow checks a route's path_guard_allow entries against its path prefix: each entry
// is an exact path or a "/prefix/*", inside the route's own path set and never all of it, at most 32
// entries of at most 256 bytes of UTF-8, with none of % { } ? [ ] \ ; , and no control or invisible
// format character, no "//", "." or ".." segment, no "*" other than a trailing "/*" and never a bare
// "/*". ValidateRoute calls it.
func ValidateGuardAllow(pathPrefix string, allow []string) error {
	if len(allow) > maxGuardAllow {
		return fmt.Errorf("path_guard_allow has %d entries; at most %d are allowed", len(allow), maxGuardAllow)
	}
	own := strings.ToLower(strings.TrimRight(pathPrefix, "/"))
	for _, e := range allow {
		if err := validateGuardAllowEntry(e); err != nil {
			return err
		}
		l := strings.ToLower(e)
		if own != "" && l != own && !strings.HasPrefix(l, own+"/") {
			return fmt.Errorf("path_guard_allow entry %q is outside the route's path_prefix %q", e, pathPrefix)
		}
		if own != "" && l == own+"/*" {
			return fmt.Errorf("path_guard_allow entry %q would let every path of the route through; use path_guard: false to turn the guard off", e)
		}
	}
	return nil
}

// guardAllowInvisible reports a character an allow entry may not hold: a control character (C0, DEL,
// C1), the line or paragraph separator, or a format character (bidi marks and overrides, zero-width
// and tag characters), which would make the entry read differently from what it matches.
func guardAllowInvisible(r rune) bool {
	if r == '\u200c' || r == '\u200d' {
		return false // ZWNJ and ZWJ: part of real words (Persian, Indic scripts) and emoji sequences
	}
	return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
}

func validateGuardAllowEntry(e string) error {
	switch {
	case len(e) > maxGuardAllowBytes:
		return fmt.Errorf("path_guard_allow entry %q is longer than %d bytes", e, maxGuardAllowBytes)
	case !strings.HasPrefix(e, "/"):
		return fmt.Errorf("path_guard_allow entry %q must start with \"/\"", e)
	case !utf8.ValidString(e):
		return fmt.Errorf("path_guard_allow entry %q is not valid UTF-8", e)
	case strings.ContainsFunc(e, guardAllowInvisible):
		r, _ := utf8.DecodeRuneInString(e[strings.IndexFunc(e, guardAllowInvisible):])
		return fmt.Errorf("path_guard_allow entry %q contains the control or invisible character U+%04X", e, r)
	case strings.ContainsAny(e, guardAllowRefused):
		i := strings.IndexAny(e, guardAllowRefused)
		return fmt.Errorf("path_guard_allow entry %q contains %q (none of %% { } ? [ ] \\ ; , may be used)", e, e[i:i+1])
	case e == "/*":
		return fmt.Errorf("path_guard_allow entry %q would let every path through; use path_guard: false to turn the guard off", e)
	case strings.Contains(e, "*") && (strings.Count(e, "*") != 1 || !strings.HasSuffix(e, "/*")):
		return fmt.Errorf("path_guard_allow entry %q may use \"*\" only as a trailing \"/*\"", e)
	case strings.Contains(e, "//"):
		return fmt.Errorf("path_guard_allow entry %q has an empty segment (\"//\")", e)
	}
	for _, seg := range strings.Split(e[1:], "/") {
		if seg == "." || seg == ".." {
			return fmt.Errorf("path_guard_allow entry %q has a %q segment", e, seg)
		}
	}
	return nil
}

// routePathSet is the path matcher of a route's own requests: none without a prefix, the prefix and
// everything under it otherwise (never a sibling: /api, not /apiv2).
func routePathSet(prefix string) []string {
	if p := strings.TrimRight(prefix, "/"); p != "" {
		return []string{p, p + "/*"}
	} else if prefix != "" {
		return []string{"/*"}
	}
	return nil
}

// guardRoute answers a request that match accepts with a 404 when its cleaned path matches
// GuardPattern, unless it is under /.well-known/ or one of allow; marked adds the access-log field.
func guardRoute(match caddyMatch, allow []string, marked bool) caddyRoute {
	m := match
	m.PathRegexp = &caddyRegexp{Pattern: GuardPattern}
	m.Not = []caddyMatch{{Path: slices.Clone(guardExempt)}}
	if len(allow) > 0 {
		m.Not = append(m.Not, caddyMatch{Path: slices.Clone(allow)})
	}
	return guardAnswer(m, marked)
}

// traversalGuardRoute answers every request whose target matches GuardTraversalPattern with the
// guard's 404, whatever its host, path and peer: one route for the whole edge, the first that answers.
func traversalGuardRoute(marked bool) caddyRoute {
	return guardAnswer(caddyMatch{Expression: uriMatches(GuardTraversalPattern)}, marked)
}

func guardAnswer(m caddyMatch, marked bool) caddyRoute {
	var handle []caddyHandler
	if marked {
		handle = append(handle, caddyHandler{Handler: "log_append", Key: GuardLogField, Value: GuardLogValue})
	}
	handle = append(handle, caddyHandler{Handler: "static_response", StatusCode: 404})
	return caddyRoute{Match: []caddyMatch{m}, Handle: handle, Terminal: true}
}

// GuardRefuses reports whether the edge's guard answers 404 for a request to rawPath (the request
// target as sent, before decoding) on route r: the target matches GuardTraversalPattern (on every
// route and host, r.GuardOff too), or the path is inside the route's path set, matches GuardPattern
// after Caddy's path cleaning, r.GuardOff is not set and neither /.well-known/ nor one of the route's
// GuardAllow entries exempts it. It is the Go twin of the rendered matchers.
func GuardRefuses(r Route, rawPath string) bool {
	// Go's server parses the request target exactly so (HTTP/1.1 request line and HTTP/2 :path); a
	// target it can't parse is answered 400 before any route.
	u, err := url.ParseRequestURI(rawPath)
	if err != nil {
		return false
	}
	// {http.request.uri} is the server's r.URL.RequestURI().
	if guardTraversalRe.MatchString(u.RequestURI()) {
		return true
	}
	if r.GuardOff || !routeTakes(r, u) {
		return false
	}
	if !guardRe.MatchString(caddyCleanPath(u.Path)) {
		return false
	}
	if caddyPathMatch(guardExempt, u) {
		return false
	}
	return len(r.GuardAllow) == 0 || !caddyPathMatch(r.GuardAllow, u)
}

// GuardTargetRefused reports whether the dot-segment and target-form rule (GuardTraversalPattern)
// answers 404 for a request to rawPath (the target as sent), on every route and host whatever its
// guard settings. False for a target Go's server answers 400.
func GuardTargetRefused(rawPath string) bool {
	u, err := url.ParseRequestURI(rawPath)
	return err == nil && guardTraversalRe.MatchString(u.RequestURI())
}

// RouteTakesPath reports whether a request to rawPath (the target's path as sent) is inside r's own
// path set as the rendered route matches it: every path without a prefix, else the prefix and what
// is under it. The host is not compared. False for a target Go's server answers 400.
func RouteTakesPath(r Route, rawPath string) bool {
	u, err := url.ParseRequestURI(rawPath)
	return err == nil && routeTakes(r, u)
}

func routeTakes(r Route, u *url.URL) bool {
	set := routePathSet(r.PathPrefix)
	return set == nil || caddyPathMatch(set, u)
}

// The rest of this file is Caddy's request path matching (Caddy 2.11.9, modules/caddyhttp
// matchers.go MatchPath and caddyhttp.go CleanPath) as it runs on Linux, for patterns without
// placeholders: the path_regexp matcher compares caddyCleanPath(r.URL.Path), the path matcher what
// caddyPathMatch computes.

// caddyCleanPath is path.Clean keeping a trailing slash (Caddy's cleanPath).
func caddyCleanPath(p string) string {
	c := path.Clean(p)
	if c != "/" && strings.HasSuffix(p, "/") {
		c += "/"
	}
	return c
}

// caddyCleanPathKeepSlashes is CleanPath(p, false): cleaned, but "//" kept.
func caddyCleanPathKeepSlashes(p string) string {
	const tmp = 0xff
	var sb strings.Builder
	for i := 0; i < len(p); i++ {
		if p[i] == '/' && i > 0 && p[i-1] == '/' {
			sb.WriteByte(tmp)
		}
		sb.WriteByte(p[i])
	}
	return strings.ReplaceAll(caddyCleanPath(sb.String()), string([]byte{tmp}), "")
}

// caddyPathMatch is Caddy's path matcher: case-insensitive, on the cleaned path (slashes merged
// unless the pattern has "//"), in escaped space where the pattern has a "%"; "*" globs, with fast
// prefix, suffix and substring forms.
func caddyPathMatch(patterns []string, u *url.URL) bool {
	reqPath := strings.ToLower(u.Path)
	for _, pat := range patterns {
		pat = strings.ToLower(pat)
		if pat == "*" {
			return true
		}
		merge := !strings.Contains(pat, "//")
		clean := caddyCleanPath
		if !merge {
			clean = caddyCleanPathKeepSlashes
		}
		if strings.Contains(pat, "%") {
			if caddyMatchEscaped(clean(u.EscapedPath()), pat) {
				return true
			}
			continue
		}
		p := clean(reqPath)
		if strings.Count(pat, "*") == 2 && strings.HasPrefix(pat, "*") && strings.HasSuffix(pat, "*") {
			if strings.Contains(p, pat[1:len(pat)-1]) {
				return true
			}
			continue
		}
		if strings.Count(pat, "*") == 1 {
			if strings.HasPrefix(pat, "*") {
				if strings.HasSuffix(p, pat[1:]) {
					return true
				}
				continue
			}
			if strings.HasSuffix(pat, "*") {
				if strings.HasPrefix(p, pat[:len(pat)-1]) {
					return true
				}
				continue
			}
		}
		if ok, _ := path.Match(pat, p); ok {
			return true
		}
	}
	return false
}

// caddyMatchEscaped is MatchPath.matchPatternWithEscapeSequence: the path is compared decoded except
// where the (lower-cased) pattern holds an escape sequence, which must stand escaped in the path too.
func caddyMatchEscaped(escapedPath, pat string) bool {
	escapedPath = strings.ToLower(escapedPath)
	var sb strings.Builder
	var iPattern, iPath int
	for iPattern < len(pat) && iPath < len(escapedPath) {
		pathCh := string(escapedPath[iPath])
		var escapedPathCh string
		if pathCh == "%" && len(escapedPath) >= iPath+3 {
			escapedPathCh = escapedPath[iPath : iPath+3]
			var err error
			if pathCh, err = url.PathUnescape(escapedPathCh); err != nil {
				return false
			}
			iPath += 2
		}
		normalize := true
		switch pat[iPattern] {
		case '%':
			if len(pat) >= iPattern+3 && pat[iPattern+1] != '*' {
				sb.WriteString(escapedPathCh)
				iPath++
				iPattern += 2
				break
			}
			iPattern++
			normalize = false
			fallthrough
		case '*':
			remaining := escapedPath[iPath:]
			until := len(escapedPath) - iPath
			if iPattern < len(pat)-1 {
				until = strings.IndexByte(remaining, pat[iPattern+1])
				if until == -1 {
					return false
				}
			}
			if until == 0 {
				break
			}
			next := remaining[:until]
			if normalize {
				var err error
				if next, err = url.PathUnescape(next); err != nil {
					return false
				}
			}
			sb.WriteString(next)
			iPath += until
		default:
			sb.WriteString(pathCh)
			iPath++
		}
		iPattern++
	}
	if iPath < len(escapedPath) {
		remaining := escapedPath[iPath:]
		if unescaped, err := url.PathUnescape(remaining); err == nil {
			sb.WriteString(unescaped)
		} else {
			sb.WriteString(remaining)
		}
	}
	pat = strings.ReplaceAll(pat, "%*", "*")
	ok, _ := path.Match(pat, strings.ToLower(sb.String()))
	return ok
}
