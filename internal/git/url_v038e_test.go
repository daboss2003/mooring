package git

import (
	"context"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

const (
	errSpaceSCP       = "repo URL must not contain spaces or control characters (for a path with a space, write it as ssh://user@host/path with the space as %20)"
	errEncodedControl = "repo URL must not contain a percent-encoded control character (%00 to %1F, or %7F)"
	errDashUserHost   = `repo URL user or host must not start with "-" (also when percent-encoded as %2D)`
)

// refusedBeforeGit checks that ValidateRepoURL refuses u with want, without echoing it, and that
// Fetch refuses it the same way before anything resolves the host or runs git.
func refusedBeforeGit(t *testing.T, u, want string) {
	t.Helper()
	err := ValidateRepoURL(u)
	if err == nil || err.Error() != want {
		t.Errorf("ValidateRepoURL(%q) = %v, want %q", u, err, want)
		return
	}
	for _, part := range []string{"example.test", "oProxyCommand", "MARK", "Project"} {
		if strings.Contains(err.Error(), part) {
			t.Errorf("ValidateRepoURL(%q) echoed the URL: %v", u, err)
		}
	}
	r, _, marker := stubGit(t)
	asked := stubLookup(t, []string{"203.0.113.5"}, nil)
	if _, ferr := r.Fetch(context.Background(), u, "refs/heads/main", Creds{}); ferr == nil || ferr.Error() != want {
		t.Errorf("Fetch(%q) = %v, want %q", u, ferr, want)
	}
	if _, serr := os.Stat(marker); serr == nil {
		t.Errorf("Fetch(%q) ran git", u)
	}
	if len(*asked) != 0 {
		t.Errorf("Fetch(%q) resolved %q", u, *asked)
	}
}

// git percent-decodes only a scheme:// URL, so the %20 advice holds there; for user@host:path
// (bracketed IPv6 host included) the refusal points at the ssh:// form instead.
func TestSpaceInSCPURLAdvisesTheSSHForm(t *testing.T) {
	for _, u := range []string{
		"git@git.example.test:My Project/r.git",
		"git.example.test:My Project/r.git",
		"git@[2001:db8::1]:My Project/r.git",
		"[2001:db8::1]:My Project/r.git",
		"git@git.example.test:o/r\t.git",
		"git@git.example.test:o/r\x00.git",
		"git@git.example.test:o/r\x7f.git",
		"git@git.example.test:o/r\u00a0.git",
		"git@git.example.test:o/x://y z.git", // "://" in the path: still not a scheme URL to git
	} {
		refusedBeforeGit(t, u, errSpaceSCP)
	}
	for _, u := range []string{
		"https://git.example.test/My Project/r.git",
		"HTTPS://git.example.test/My Project/r.git",
		"ssh://git@git.example.test/My Project/r.git",
		"ssh://git@[2001:db8::1]/My Project/r.git",
		"ssh://git@git.example.test:2222/o/r\t.git",
		"git+ssh://git@git.example.test/o/r z.git",
	} {
		refusedBeforeGit(t, u, errSpaceURL)
	}
}

// The advice works with the real git: an ssh:// URL's %20 reaches the server as a space, while
// the same %20 in user@host:path is sent as written. The fake ssh serves the path git asks for.
func TestSSHFormWithEncodedSpaceFetchesThePathWithTheSpace(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	src, want := gitFixture(t, func(dir string) {
		if err := os.WriteFile(filepath.Join(dir, "mooring.yaml"), []byte("services: {}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	})
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "My Project"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Dir(src.dir), filepath.Join(root, "My Project", "r.git")); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cmds := filepath.Join(dir, "cmds")
	script := "#!/bin/sh\n" +
		"for last; do :; done\n" + // the remote command is ssh's last argument
		"printf '%s\\n' \"$last\" >> '" + cmds + "'\n" +
		"eval \"set -- $last\"\n" +
		"p=$2; case $p in /*) ;; *) p=/$p;; esac\n" +
		"exec git upload-pack '" + root + "'\"$p\"\n"
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(script), 0o755); err != nil { // #nosec G306 -- test stub must be executable
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	stubLookup(t, []string{"203.0.113.5"}, nil)

	r, err := Open(filepath.Join(t.TempDir(), "repo"))
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"ssh://git@git.example.test/My%20Project/r.git", "ssh://git@[2001:db8::1]/My%20Project/r.git"} {
		_ = os.Remove(cmds)
		if sha, err := r.Fetch(context.Background(), u, "refs/heads/main", Creds{}); err != nil || sha != want {
			t.Errorf("Fetch(%q) = %q, %v; want %s", u, sha, err, want)
		}
		if got := strings.Join(lines(t, cmds), "|"); got != "git-upload-pack '/My Project/r.git'" {
			t.Errorf("Fetch(%q): git asked the server for %q", u, got)
		}
	}
	_ = os.Remove(cmds)
	if _, err := r.Fetch(context.Background(), "git@git.example.test:My%20Project/r.git", "refs/heads/main", Creds{}); err == nil {
		t.Error("the scp form with %20 fetched; the advice to use ssh:// would be needless")
	}
	if got := strings.Join(lines(t, cmds), "|"); got != "git-upload-pack 'My%20Project/r.git'" {
		t.Errorf("scp form: git asked the server for %q", got)
	}
}

// Abuse: git decodes an ssh:// URL before it hands "user@host" to ssh, so a user or host that
// decodes to a leading "-" is refused in every scheme URL, written plainly or encoded, and
// wherever an "@" (a decoded %40 too) could end the user.
func TestAbuseValidateRepoURLRefusesDashUserOrHost(t *testing.T) {
	for _, u := range []string{
		"ssh://%2doProxyCommand=touch%20MARK@git.example.test/o/r.git",
		"ssh://%2DoProxyCommand=touch%20MARK@git.example.test/o/r.git",
		"ssh://-oProxyCommand=touch%20MARK@git.example.test/o/r.git",
		"SSH://%2doProxyCommand=touch@git.example.test/o/r.git",
		"ssh://%2doProxyCommand=touch/o/r.git",
		"ssh://git@%2doProxyCommand=touch/o/r.git",
		"ssh://git@%2DoProxyCommand:22/o/r.git",
		"ssh://git@-oProxyCommand=touch/o/r.git",
		"ssh://git@[%2doProxyCommand]/o/r.git",
		"ssh://[-oProxyCommand]/o/r.git",
		"ssh://git@git.example.test%40-oProxyCommand=touch/o/r.git",
		"ssh://git%40-oProxyCommand=touch@git.example.test/o/r.git",
		"ssh://git@git.example.test%40%2doProxyCommand=touch/o/r.git",
		"https://%2doProxyCommand@git.example.test/o/r.git",
		"https://-oProxyCommand@git.example.test/o/r.git",
		"https://%2dgit.example.test/o/r.git",
		"ssh://git@git.example.test?@-oProxyCommand=touch/o/r.git", // ssh splits "user@host" at the last "@"
		" ssh://%2doProxyCommand=touch@git.example.test/o/r.git\n",
	} {
		refusedBeforeGit(t, u, errDashUserHost)
	}
	// The scp form isn't decoded; a leading "-" there is refused by the rules it always had.
	for _, u := range []string{
		"-oProxyCommand=touch@git.example.test:o/r.git",
		"git@-oProxyCommand=touch:o/r.git",
		"git@%2doProxyCommand=touch:o/r.git",
		"git@[-oProxyCommand]:o/r.git",
		"[%2d1]:o/r.git",
	} {
		if err := ValidateRepoURL(u); err == nil {
			t.Errorf("ValidateRepoURL(%q) accepted it", u)
		}
	}
}

// Abuse: a percent-encoded control character (%00–%1F, %7F, either case) is refused in every
// form, wherever it is: git decodes it into the command it sends the server.
func TestAbuseValidateRepoURLRefusesEncodedControlCharacters(t *testing.T) {
	for _, code := range []string{"%00", "%0a", "%0A", "%0d", "%09", "%1b", "%1F", "%7f", "%7F"} {
		for _, u := range []string{
			"https://git.example.test/o/r" + code + ".git",
			"https://git.example.test/o/r.git?x=" + code,
			"https://git.example.test/o/r.git#" + code,
			"https://u" + code + "@git.example.test/o/r.git",
			"ssh://git@git.example.test/o/r" + code + ".git",
			"ssh://git" + code + "@git.example.test/o/r.git",
			"ssh://git@[2001:db8::1]/o/r" + code + ".git",
			"git@git.example.test:o/r" + code + ".git",
			"git@[2001:db8::1]:o/r" + code + ".git",
			"https://git.example.test/o/%" + code + ".git", // "%%0a": git decodes the second
		} {
			refusedBeforeGit(t, u, errEncodedControl)
		}
	}
}

// Ordinary encodings, and a "-" anywhere but at the start of the user or host, still pass.
func TestValidateRepoURLKeepsLegitimateEncodings(t *testing.T) {
	for _, u := range []string{
		"https://git.example.test/o/My%20Project/r.git",
		"https://dev.example.test/org/My%20Project/_git/r%C3%A9po",
		"https://git.example.test/o/r%2Fx.git",
		"https://git.example.test/o/r%2fx.git",
		"https://git.example.test/o/%2Dr.git",
		"https://git.example.test/o/-r.git",
		"https://git.example.test/o/r.git?ref=%2d1",
		"https://git.example.test/o/r%250a.git",
		"https://git.example.test/o/%25%30a.git",
		"https://git.example.test/o/r%20.git",
		"https://x-access-token@git.example.test/o/r.git",
		"https://git.example.test:8443/o/r.git",
		"ssh://git@git.example.test/My%20Project/r.git",
		"ssh://git@git.example.test:2222/o/r%2D1.git",
		"ssh://git-user@my-host.example.test/o/r.git",
		"ssh://git@[2001:db8::1]/My%20Project/r.git",
		"ssh://git@[2001:db8::1]:2222/o/r.git",
		"git@git.example.test:o/r%20x.git",
		"git@my-host.example.test:o/-r.git",
		"git@[2001:db8::1]:My%20Project/r.git",
	} {
		if err := ValidateRepoURL(u); err != nil {
			t.Errorf("ValidateRepoURL(%q) refused a valid URL: %v", u, err)
		}
	}
	// A zone stays refused with its own message (%25 is "%").
	for _, u := range []string{"ssh://git@[2001:db8::1%25eth0]/o/r.git", "https://[2001:db8::1%25eth0]/o/r.git"} {
		if err := ValidateRepoURL(u); err == nil || !strings.Contains(err.Error(), "zone") {
			t.Errorf("ValidateRepoURL(%q) = %v, want the zone refusal", u, err)
		}
	}
}

// The real git fetches over https through the pin, with the URL after "--" and a %20 in its
// path, from git's own http-backend behind a TLS server.
func TestFetchOnceOverHTTPSWithRealGit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	out, err := exec.Command("git", "--exec-path").Output()
	if err != nil {
		t.Skip("git --exec-path failed")
	}
	backend := filepath.Join(strings.TrimSpace(string(out)), "git-http-backend")
	if _, err := os.Stat(backend); err != nil {
		t.Skip("git-http-backend not available")
	}
	src, want := gitFixture(t, func(dir string) {
		if err := os.WriteFile(filepath.Join(dir, "mooring.yaml"), []byte("services: {}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	})
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "My Project"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(src.dir, filepath.Join(root, "My Project", "r.git")); err != nil {
		t.Fatal(err)
	}
	var paths []string
	var mu sync.Mutex
	cgiH := &cgi.Handler{Path: backend, Env: []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null"}}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		cgiH.ServeHTTP(w, r)
	}))
	defer srv.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	// httptest's certificate names example.com; the pin sends that name to the test server.
	u := "https://example.com:" + strconv.Itoa(port) + "/My%20Project/r.git"
	if err := ValidateRepoURL(u); err != nil {
		t.Fatalf("ValidateRepoURL(%q): %v", u, err)
	}
	rm := remote{scheme: "https", host: "example.com", port: strconv.Itoa(port), addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, named: true}
	r, err := Open(filepath.Join(t.TempDir(), "repo"))
	if err != nil {
		t.Fatal(err)
	}
	sha, err := r.fetchOnce(context.Background(), []string{"GIT_SSL_CAINFO=" + ca}, []string{"-c", "http.curloptResolve=" + curlResolveEntry(rm)}, u, "+refs/heads/main:"+StagedRef, "")
	if err != nil || sha != want {
		t.Fatalf("fetchOnce = %q, %v (%s); want %s", sha, err, RawStderr(err), want)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(paths) == 0 || paths[0] != "/My Project/r.git/info/refs" {
		t.Errorf("server saw %q, want /My Project/r.git/info/refs first", paths)
	}
}
