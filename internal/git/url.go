// Package git is the HARDENED git read/fetch layer (plan §7.6 + §15). A connected
// repo is attacker-controlled: merely fetching, diffing, or checking out can run
// code via .gitattributes filter/textconv, LFS smudge, fsmonitor/sshCommand,
// hooks, and submodule ext::. Every invocation here is run config-/attribute-
// proof with static argv (never a shell); file bytes are read via `cat-file`
// from the object store (no worktree, no smudge); symlink/gitlink tree modes are
// rejected; and the remote URL passes an SSRF allowlist.
package git

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/daboss2003/mooring/internal/opsclient"
)

// ValidateRepoURL enforces the §15 SSRF allowlist on a git remote: scheme ∈
// {https, ssh} (incl. scp-like git@host:path), and a literal-IP host may not be
// loopback/link-local/metadata. Credentials must never be embedded in the URL. Surrounding
// whitespace is trimmed; a URL starting with "-" (git would read it as an option), holding
// whitespace or a control character, or a percent-encoded control character anywhere, and a
// scheme URL whose user or host decodes to a leading "-", are refused.
func ValidateRepoURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return errors.New("repo URL is required")
	}
	if strings.HasPrefix(raw, "-") {
		return errors.New(`repo URL must not start with "-"`)
	}
	if strings.IndexFunc(raw, func(c rune) bool { return unicode.IsSpace(c) || unicode.IsControl(c) }) >= 0 {
		if !isSchemeURL(raw) { // git sends user@host:path as written: a %20 there is no space
			return errors.New("repo URL must not contain spaces or control characters (for a path with a space, write it as ssh://user@host/path with the space as %20)")
		}
		return errors.New("repo URL must not contain spaces or control characters (write a space in the path as %20)")
	}
	if encodedControl.MatchString(raw) {
		return errors.New("repo URL must not contain a percent-encoded control character (%00 to %1F, or %7F)")
	}
	if isSchemeURL(raw) && dashUserOrHost(raw) {
		return errors.New(`repo URL user or host must not start with "-" (also when percent-encoded as %2D)`)
	}
	host, scheme, hasUserinfoPassword, err := repoHost(raw)
	if err != nil {
		return err
	}
	if scheme != "https" && scheme != "ssh" {
		return errors.New("repo URL must be https:// or ssh:// (or git@host:path)")
	}
	if hasUserinfoPassword {
		return errors.New("do not embed credentials in the repo URL; use the PAT/deploy-key field")
	}
	if host == "" {
		return errors.New("repo URL must include a host")
	}
	if strings.EqualFold(host, "localhost") {
		return errors.New("repo URL must not be loopback")
	}
	ip, perr := netip.ParseAddr(host)
	if perr == nil && ip.Zone() != "" { // a zone names one of this host's interfaces, never a remote's
		return errors.New("repo URL host must not name an IPv6 zone (%…)")
	}
	if perr == nil && opsclient.IsBlockedAddr(ip.Unmap()) {
		return errors.New("repo URL host must not be a loopback/link-local/metadata address")
	}
	if perr != nil && !isDNSHostname(host) {
		return errors.New("repo URL host must be a DNS name (letters, digits and hyphens, dot-separated) or an IP address")
	}
	return nil
}

// encodedControl matches a percent-encoded control character, %00–%1F or %7F, in either case.
// "%" is no hex digit, so every match is an escape a decoder reads ("%%0a" holds one).
// Intentional: refused in user@host:path too, which git sends as written — the server, or
// whatever reads the path after it, may decode it.
var encodedControl = regexp.MustCompile(`%(?:[01][0-9A-Fa-f]|7[Ff])`)

// isSchemeURL reports whether git reads raw as a scheme://… URL (git's is_url: letters, digits,
// "+", "-" and "." before the first ":", the first a letter or digit, then "//"). Git
// percent-decodes only such a URL, the user and host included; [user@]host:path it takes as written.
func isSchemeURL(raw string) bool {
	i := strings.IndexByte(raw, ':')
	if i < 1 || !strings.HasPrefix(raw[i:], "://") {
		return false
	}
	for j := 0; j < i; j++ {
		c := raw[j]
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !alnum && (j == 0 || c != '+' && c != '-' && c != '.') {
			return false
		}
	}
	return true
}

// dashUserOrHost reports whether a scheme URL's user or host starts with "-" (or "[-") once its
// %XX escapes are decoded, as git decodes an ssh:// URL before it gives "user@host" to ssh. The
// authority is read up to the first "/" (git's reading for ssh://; curl's, which also ends at
// "?" or "#", is a prefix of it), and every "@" in it, a decoded "%40" too, is taken as a place
// the host could start: ssh splits at the last "@", other readers at the first.
func dashUserOrHost(raw string) bool {
	auth := raw[strings.Index(raw, "://")+3:]
	if i := strings.IndexByte(auth, '/'); i >= 0 {
		auth = auth[:i]
	}
	auth = percentDecode(auth)
	dash := func(s string) bool { return strings.HasPrefix(strings.TrimPrefix(s, "["), "-") }
	if dash(auth) {
		return true
	}
	for i := 0; i < len(auth); i++ {
		if auth[i] == '@' && dash(auth[i+1:]) {
			return true
		}
	}
	return false
}

// percentDecode decodes every %XX escape in s, either case, as git's url_decode does; a "%" not
// followed by two hex digits stays as written.
func percentDecode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if hi, okHi := unhex(s[i+1]); okHi {
				if lo, okLo := unhex(s[i+2]); okLo {
					b.WriteByte(hi<<4 | lo)
					i += 2
					continue
				}
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// unhex returns a hex digit's value, and false for a byte that isn't one.
func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// hostLabel is one DNS label: letters, digits and inner hyphens, at most 63 characters.
var hostLabel = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// isDNSHostname reports whether host is a strict DNS hostname whose last label starts with a
// letter. The last-label rule refuses the forms git, ssh and curl hand to inet_aton, which
// reads them as IPv4 (127.1, 2130706433, 0x7f000001, 0177.0.0.1); a real top-level domain
// never starts with a digit.
func isDNSHostname(host string) bool {
	if len(host) > 253 {
		return false
	}
	labels := strings.Split(host, ".")
	for _, l := range labels {
		if !hostLabel.MatchString(l) {
			return false
		}
	}
	last := labels[len(labels)-1][0]
	return last >= 'a' && last <= 'z' || last >= 'A' && last <= 'Z'
}

// RepoScheme returns a repo URL's transport ("https" or "ssh"), or "" if it can't be determined.
// Callers use it to match a credential type to the URL (an SSH key can't auth an https:// URL).
func RepoScheme(raw string) string {
	_, scheme, _, err := repoHost(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return scheme
}

// RepoHostName returns a repo URL's host (e.g. "github.com"), or "" if it can't be determined.
func RepoHostName(raw string) string {
	host, _, _, err := repoHost(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return host
}

// errBracketHost refuses an scp-like URL whose bracketed host isn't an IPv6 address followed by
// ":" and the path, or that git would read another way.
var errBracketHost = errors.New("repo URL host in brackets must be an IPv6 address, as in git@[2001:db8::1]:owner/repo.git")

// repoHost extracts (host, scheme, hasPassword) from an https or ssh/scp URL.
func repoHost(raw string) (host, scheme string, hasPassword bool, err error) {
	// scp-like syntax: [user@]host:path (no scheme, no slashes before the colon)
	if !strings.Contains(raw, "://") {
		// git reads the host in brackets ([user@][2001:db8::1]:path) where the first "@[" is, else
		// at the start; the URL is taken that way only when nothing else could be read as the user.
		open := -1
		if i := strings.Index(raw, "@["); i >= 0 {
			if strings.ContainsAny(raw[:i], "@:/[]") {
				return "", "", false, errBracketHost
			}
			open = i + 1
		} else if strings.HasPrefix(raw, "[") {
			open = 0
		}
		if open >= 0 {
			end := strings.IndexByte(raw[open:], ']')
			if end < 0 || !strings.HasPrefix(raw[open+end+1:], ":") {
				return "", "", false, errBracketHost
			}
			h := raw[open+1 : open+end]
			if ip, perr := netip.ParseAddr(h); perr != nil || !ip.Is6() {
				return "", "", false, errBracketHost
			}
			return h, "ssh", false, nil
		}
		at := strings.IndexByte(raw, '@')
		colon := strings.IndexByte(raw, ':')
		if colon < 0 || (strings.IndexByte(raw, '/') >= 0 && strings.IndexByte(raw, '/') < colon) {
			return "", "", false, fmt.Errorf("unrecognized repo URL %q", raw)
		}
		h := raw[:colon]
		if at >= 0 && at < colon {
			h = raw[at+1 : colon]
		}
		return h, "ssh", false, nil
	}
	u, perr := url.Parse(raw)
	if perr != nil {
		return "", "", false, fmt.Errorf("invalid repo URL")
	}
	pw := false
	if u.User != nil {
		_, pw = u.User.Password()
	}
	return u.Hostname(), u.Scheme, pw, nil
}

// remote is a git remote checked for fetching: the host the URL names and the addresses the
// fetch may connect to.
type remote struct {
	scheme string       // "https" or "ssh"
	host   string       // lower-case, as the URL names it
	port   string       // the URL's port or the scheme default
	addrs  []netip.Addr // the checked addresses in resolver order, at most maxPinnedAddrs; the host itself when it is an IP literal
	addr   netip.Addr   // the address an ssh attempt connects to: addrs[0] until Fetch moves on
	named  bool         // host is a DNS name (not an IP literal), so something resolves it
}

// maxPinnedAddrs caps how many checked addresses a fetch is pinned to.
// Intentional: 8, not all — a name answering a long list (hostile or misconfigured DNS) can't
// make one fetch walk it or build an outsized curl setting; every address is still checked.
const maxPinnedAddrs = 8

// lookupHost resolves a remote's host. A var so a test can answer for DNS.
var lookupHost = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// checkRemote refuses whatever ValidateRepoURL refuses (a URL stored before a rule was added
// included), then resolves the repo URL's host and refuses it when ANY address is blocked
// (loopback, link-local incl. the metadata IP, multicast, unspecified; private/LAN is
// allowed), so a name can't point Mooring's fetch at the host itself. It fails closed when
// the name doesn't resolve. The fetch is pinned to the checked addresses, de-duplicated, in
// resolver order. A lookup that the fetch's context ended returns the fetch's own timed-out or
// cancelled error (fetchError).
func checkRemote(ctx context.Context, raw string) (remote, error) {
	if err := ValidateRepoURL(raw); err != nil {
		return remote{}, err
	}
	raw = strings.TrimSpace(raw)
	host, scheme, _, err := repoHost(raw)
	if err != nil {
		return remote{}, err
	}
	rm := remote{scheme: scheme, host: strings.ToLower(host), port: "22"}
	if scheme == "https" {
		rm.port = "443"
	}
	if strings.Contains(raw, "://") {
		if u, perr := url.Parse(raw); perr == nil && u.Port() != "" {
			rm.port = u.Port()
		}
	}
	if ip, perr := netip.ParseAddr(host); perr == nil {
		rm.addr = ip.Unmap()
		if opsclient.IsBlockedAddr(rm.addr) {
			return remote{}, blockedRemoteErr(rm.addr)
		}
		rm.addrs = []netip.Addr{rm.addr}
		return rm, nil
	}
	rm.named = true
	addrs, err := lookupHost(ctx, rm.host)
	if err != nil || len(addrs) == 0 {
		raw := "no addresses"
		if err != nil {
			raw = err.Error()
		}
		if ctx.Err() != nil {
			return remote{}, fetchError(ctx, nil, []byte(raw), err)
		}
		return remote{}, &gitError{msg: "git: could not resolve the repo host — check the repo URL and the server's DNS", raw: raw}
	}
	for _, a := range addrs {
		a = a.Unmap()
		if opsclient.IsBlockedAddr(a) {
			return remote{}, blockedRemoteErr(a)
		}
		if len(rm.addrs) < maxPinnedAddrs && !slices.Contains(rm.addrs, a) {
			rm.addrs = append(rm.addrs, a)
		}
	}
	rm.addr = rm.addrs[0]
	return rm, nil
}

func blockedRemoteErr(ip netip.Addr) error {
	class := "a loopback, link-local or metadata"
	switch {
	case ip.IsLoopback():
		class = "a loopback"
	case ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast():
		class = "a link-local"
	case ip.IsMulticast():
		class = "a multicast"
	case ip.IsUnspecified():
		class = "an unspecified"
	}
	return fmt.Errorf("git: the repo host resolves to %s address (%s); Mooring doesn't fetch from loopback, link-local or metadata addresses", class, ip)
}
