// Package webhookpath recognises the paths of Mooring's webhook URLs, which hold a URL token, so a log or a record
// can keep a request's path without the token.
package webhookpath

import "strings"

// Redact is path without what follows its webhook prefix: a path whose first non-empty "/"-separated segment is
// "webhook" in any letter case is "/webhook/…", or "/webhook/pr/…" when its next non-empty segment is "pr" in any
// letter case; ok reports whether path was one. Any other path is returned as it is.
//
// Intentional: everything after the prefix is dropped, not only a token-shaped segment. The token is what follows
// the prefix, the database stores it only as a hash, and a delivery's path may arrive in another letter case or with
// an extra slash; an app's own /webhook/ paths lose their detail too.
func Redact(path string) (redacted string, ok bool) {
	first, rest := nextSegment(path)
	if !strings.EqualFold(first, "webhook") {
		return path, false
	}
	if second, _ := nextSegment(rest); strings.EqualFold(second, "pr") {
		return "/webhook/pr/…", true
	}
	return "/webhook/…", true
}

// nextSegment is the first non-empty "/"-separated segment of path and what follows it.
func nextSegment(path string) (segment, rest string) {
	segment, rest, _ = strings.Cut(strings.TrimLeft(path, "/"), "/")
	return segment, rest
}
