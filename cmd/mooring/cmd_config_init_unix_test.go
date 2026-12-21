//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package main

import (
	"bufio"
	"bytes"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/crypto"
)

// The init tests run without root or a terminal: the uid gate, the terminal, the clock, the
// generators, the memory reader, the group lookup and chown are injected, and "this user" stands
// in for root as the owner of the directory and of what is created.

const (
	initPassword = "correct horse battery"
	initGID      = 4242
	initEmail    = "ops@example.com"
)

// Built, not written out: no fixture has the shape of a real credential.
var (
	initKey  = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x5a}, 32))
	initTOTP = base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(bytes.Repeat([]byte{0xa7}, 20))
	initNow  = time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
)

type initFixture struct {
	t         *testing.T
	dir, path string
	tty       *bytes.Buffer // the terminal
	out       *bytes.Buffer // stdout
	errOut    *bytes.Buffer // stderr
	w         *configInit
	secrets   []string // what the no-echo reader returns, in order
	chowns    [][2]int
	synced    []string
	restored  int
	exits     []int
	// restoredAtExit and lockFreeAtExit are the state when the signal handler ended the process.
	restoredAtExit int
	lockFreeAtExit bool
	hashes         []string
}

// initCode is the code an authenticator shows for the fixture's secret at the fixture's time.
func initCode(t *testing.T) string {
	t.Helper()
	code, err := crypto.GenerateTOTPCode(initTOTP, initNow)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

// initLines joins the answers typed at the line prompts.
func initLines(answers ...string) string {
	if len(answers) == 0 {
		return ""
	}
	return strings.Join(answers, "\n") + "\n"
}

// defaultInitAnswers are the line answers of the default run: Enter for the username, Enter (yes)
// for two-factor, the code, the email, Enter (SSH tunnel), Enter (no base domain).
func defaultInitAnswers(t *testing.T) []string {
	return []string{"", "", initCode(t), initEmail, "", ""}
}

func newInitFixture(t *testing.T, lines string, secrets ...string) *initFixture {
	t.Helper()
	dir := t.TempDir()
	fx := &initFixture{
		t: t, dir: dir, path: filepath.Join(dir, "config.yaml"),
		tty: &bytes.Buffer{}, out: &bytes.Buffer{}, errOut: &bytes.Buffer{},
		secrets: secrets,
	}
	fx.w = &configInit{
		path:   fx.path,
		tty:    fx.tty,
		in:     bufio.NewReader(strings.NewReader(lines)),
		out:    fx.out,
		errOut: fx.errOut,
		readSecret: func(prompt string) (string, error) {
			fmt.Fprint(fx.tty, prompt)
			if len(fx.secrets) == 0 {
				return "", io.EOF
			}
			s := fx.secrets[0]
			fx.secrets = fx.secrets[1:]
			fmt.Fprintln(fx.tty)
			return s, nil
		},
		euid:        func() int { return 0 },
		interactive: func() bool { return true },
		now:         func() time.Time { return initNow },
		newKey:      func() string { return initKey },
		newTOTP:     func() (string, error) { return initTOTP, nil },
		hashPassword: func(pw string) (string, error) {
			h, err := hashOwnerPassword(pw, defaultArgon2MemMiB)
			fx.hashes = append(fx.hashes, h)
			return h, err
		},
		mem:      func() (uint64, uint64, bool) { return 8 << 30, 0, true },
		groupID:  func(string) (int, bool) { return initGID, true },
		detectIP: func() string { return "" },
		render:   renderInitConfig,
		chown: func(_ *os.File, uid, gid int) error {
			fx.chowns = append(fx.chowns, [2]int{uid, gid})
			return nil
		},
		syncDir: func(dir string) error {
			fx.synced = append(fx.synced, dir)
			return syncDir(dir)
		},
		saveTerm: func() func() { return func() { fx.restored++ } },
		exit: func(code int) {
			fx.exits = append(fx.exits, code)
			fx.restoredAtExit, fx.lockFreeAtExit = fx.restored, lockFree(t, dir)
		},
	}
	return fx
}

// run runs the wizard; it returns the exit status and everything printed anywhere.
func (fx *initFixture) run() (int, string) {
	var w bytes.Buffer
	code := exitStatus("config", fx.w.run(), &w)
	fx.errOut.Write(w.Bytes())
	return code, fx.tty.String() + fx.out.String() + fx.errOut.String()
}

// load parses the installed file with the parser serve uses.
func (fx *initFixture) load() *config.Config {
	fx.t.Helper()
	raw, err := os.ReadFile(fx.path)
	if err != nil {
		fx.t.Fatalf("the file was not written: %v\ntty:\n%s\nout:\n%s\nerr:\n%s", err, fx.tty, fx.out, fx.errOut)
	}
	cfg, err := config.ParseNamed(raw, fx.path)
	if err != nil {
		fx.t.Fatalf("the installed file is refused: %v\n%s", err, raw)
	}
	return cfg
}

// mustNotExist fails when anything is at the config path, or a copy was left in the directory.
func (fx *initFixture) mustNotExist() {
	fx.t.Helper()
	if _, err := os.Lstat(fx.path); !errors.Is(err, fs.ErrNotExist) {
		fx.t.Fatalf("%s was written (lstat: %v)", fx.path, err)
	}
	if l := leftovers(fx.t, fx.dir); len(l) != 0 {
		fx.t.Fatalf("copies left behind: %v", l)
	}
	if !lockFree(fx.t, fx.dir) {
		fx.t.Fatal("the lock is still held")
	}
}

func wantContains(t *testing.T, where, got string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(got, w) {
			t.Errorf("%s: missing %q in:\n%s", where, w, got)
		}
	}
}

// --- rendering ------------------------------------------------------------------------------

func initAnswersFor(hostname, totp, base bool, small bool) initAnswers {
	a := initAnswers{
		Username:      "operator",
		EncryptionKey: initKey,
		PasswordHash:  mustInitHash(),
		ACMEEmail:     initEmail,
	}
	if totp {
		a.TOTPSecret = initTOTP
	}
	if hostname {
		a.AdminHostname = "mooring.example.com"
		a.Allow = []string{"203.0.113.7", "2001:db8::/48"}
	}
	if base {
		a.BaseDomain = "apps.example.com"
	}
	if small {
		a.SmallHost, a.MemMiB = true, 1024
	}
	return a
}

var initHashOnce string

func mustInitHash() string {
	if initHashOnce == "" {
		h, err := hashOwnerPassword(initPassword, defaultArgon2MemMiB)
		if err != nil {
			panic(err)
		}
		initHashOnce = h
	}
	return initHashOnce
}

// TestInitRenderLoads: every combination of answers renders a file serve's parser accepts, holding
// exactly the answers.
func TestInitRenderLoads(t *testing.T) {
	for _, hostname := range []bool{false, true} {
		for _, totp := range []bool{false, true} {
			for _, base := range []bool{false, true} {
				for _, small := range []bool{false, true} {
					name := fmt.Sprintf("hostname=%v/totp=%v/base=%v/small=%v", hostname, totp, base, small)
					t.Run(name, func(t *testing.T) {
						a := initAnswersFor(hostname, totp, base, small)
						text, err := renderInitConfig(a)
						if err != nil {
							t.Fatal(err)
						}
						cfg, err := config.ParseNamed([]byte(text), "config.yaml")
						if err != nil {
							t.Fatalf("refused: %v\n%s", refusalText(err), text)
						}
						if err := initMatches(cfg, a); err != nil {
							t.Fatalf("%v\n%s", err, text)
						}
						if first, _, _ := strings.Cut(text, "\n"); first != "# yaml-language-server: $schema=https://daboss2003.github.io/mooring/schema/config.schema.json" {
							t.Errorf("first line = %q, want the schema modeline", first)
						}
						if cfg.Edge.ACMECA != "https://acme-v02.api.letsencrypt.org/directory" {
							t.Errorf("acme_ca = %q", cfg.Edge.ACMECA)
						}
						want := []string{"127.0.0.1/32", "::1/128"}
						want = append(want, a.Allow...)
						if !slices.Equal(cfg.IPAllowlist, want) {
							t.Errorf("ip_allowlist = %v, want %v", cfg.IPAllowlist, want)
						}
						if (cfg.Auth.TOTPSecret != "") != totp || (cfg.Admin.Hostname != "") != hostname || (cfg.Edge.BaseDomain != "") != base {
							t.Errorf("totp/hostname/base_domain do not follow the answers:\n%s", text)
						}
						// Keys whose default is right are not written.
						for _, key := range []string{"bind_addr:", "data_dir:", "mode:", "write_plane_min_mb", "docker:", "security_logs:"} {
							if strings.Contains(text, key) {
								t.Errorf("%q is written; its default was to be left alone:\n%s", key, text)
							}
						}
						assertSmallHostLines(t, text, cfg, small)
					})
				}
			}
		}
	}
}

// assertSmallHostLines: on a small host builds are serial and the scan switches are comments; on
// any host no scan is off and the write-plane floor is untouched.
func assertSmallHostLines(t *testing.T, text string, cfg *config.Config, small bool) {
	t.Helper()
	if cfg.Server.ImageScanEnabled != nil || cfg.Server.HostScanEnabled != nil || cfg.Server.VersionCheckEnabled != nil {
		t.Errorf("a scan switch is set; the wizard never turns one off:\n%s", text)
	}
	if !cfg.Server.ImageScanOn() || !cfg.Server.HostScanOn() {
		t.Errorf("a scan is off:\n%s", text)
	}
	if cfg.Docker.WritePlaneMinMB != 0 {
		t.Errorf("docker.write_plane_min_mb = %d, want unset", cfg.Docker.WritePlaneMinMB)
	}
	lines := strings.Split(text, "\n")
	has := func(line string) bool { return slices.Contains(lines, line) }
	if !small {
		if cfg.Server.BuildConcurrency != "" || strings.Contains(text, "scan_enabled") {
			t.Errorf("small-server lines on a large host:\n%s", text)
		}
		return
	}
	if cfg.Server.BuildConcurrency != "serial" || !has("  build_concurrency: serial") {
		t.Errorf("server.build_concurrency = %q, want serial written out:\n%s", cfg.Server.BuildConcurrency, text)
	}
	for _, want := range []string{"  # image_scan_enabled: false", "  # host_scan_enabled: false"} {
		if !has(want) {
			t.Errorf("missing the commented line %q:\n%s", want, text)
		}
	}
}

// TestInitRenderHostileValues: no answer can add a key, change another value or break the file.
// Every value goes through the YAML encoder; the file either holds exactly the answers or the
// renderer refuses.
func TestInitRenderHostileValues(t *testing.T) {
	long := strings.Repeat("long value with spaces: and #hashes ", 3000)
	// mustRender are the cases that must be written faithfully (a renderer that refuses everything
	// would pass the rest).
	hostile := []struct {
		v          string
		mustRender bool
	}{
		{"x: y", true}, {"a # b", true}, {`"quoted"`, true}, {`'single'`, true}, {`back\slash`, true},
		{"line1\nencryption_key: evil\nadmin:\n  hostname: evil.example.com", true},
		{"cr\r\nadmin:\r\n  hostname: evil.example.com", true},
		{"*alias", true}, {"&anchor", true}, {"!tag", true}, {"!!binary x", true}, {"- item", true},
		{"{a: b}", true}, {"[a, b]", true}, {"|", true}, {">", true}, {"%YAML 1.2", true}, {"@at", true},
		{"`tick`", true}, {"\ttab", true}, {" leading", true}, {"trailing ", true},
		{"null", true}, {"~", true}, {"true", true}, {"123", true}, {"0x1f", true}, {"1e3", true},
		{"---", true}, {"...", true}, {"# comment", true}, {": colon", true}, {"key:", true},
		{long, true},
		{"\xff\xfe not utf-8 \x80", true},
		{"\u2028line sep\u2029", true}, {"next\u0085line", true}, {"\ufeffbom", true},
		{"esc\x1b[31m", true}, {"nul\x00byte", false}, {"bell\a", true},
	}
	fields := []struct {
		name string
		set  func(a *initAnswers, v string)
	}{
		{"username", func(a *initAnswers, v string) { a.Username = v }},
		{"acme_email", func(a *initAnswers, v string) { a.ACMEEmail = v }},
		{"hostname", func(a *initAnswers, v string) { a.AdminHostname = v }},
		{"base_domain", func(a *initAnswers, v string) { a.BaseDomain = v }},
		{"allow", func(a *initAnswers, v string) { a.Allow = []string{"203.0.113.7", v, "198.51.100.0/24"} }},
		{"totp", func(a *initAnswers, v string) { a.TOTPSecret = v }},
		{"key", func(a *initAnswers, v string) { a.EncryptionKey = v }},
		{"hash", func(a *initAnswers, v string) { a.PasswordHash = v }},
	}
	for _, f := range fields {
		for i, h := range hostile {
			t.Run(fmt.Sprintf("%s/%d", f.name, i), func(t *testing.T) {
				a := initAnswersFor(true, true, true, true)
				f.set(&a, h.v)
				text, err := renderInitConfig(a)
				if err != nil {
					if h.mustRender {
						t.Fatalf("refused to render %q: %v", h.v, err)
					}
					return
				}
				// The plain decoder, without validation: what is in the file, whatever serve
				// thinks of it.
				var got config.Config
				if err := yaml.Unmarshal([]byte(text), &got); err != nil {
					t.Fatalf("the file is not YAML: %v\n%s", err, text)
				}
				if err := initMatches(&got, a); err != nil {
					t.Fatalf("%v\n%s", err, text)
				}
				var top map[string]any
				if err := yaml.Unmarshal([]byte(text), &top); err != nil {
					t.Fatal(err)
				}
				var keys []string
				for k := range top {
					keys = append(keys, k)
				}
				slices.Sort(keys)
				if want := []string{"admin", "auth", "edge", "encryption_key", "ip_allowlist", "server"}; !slices.Equal(keys, want) {
					t.Fatalf("top-level keys = %v, want %v\n%s", keys, want, text)
				}
				for _, block := range []string{"admin", "auth", "edge", "server"} {
					m, _ := top[block].(map[string]any)
					wantN := map[string]int{"admin": 1, "auth": 3, "edge": 3, "server": 1}[block]
					if len(m) != wantN {
						t.Fatalf("%s has %d keys, want %d\n%s", block, len(m), wantN, text)
					}
				}
				// The strict parser agrees whenever it accepts the file.
				if cfg, err := config.ParseNamed([]byte(text), "config.yaml"); err == nil {
					if err := initMatches(cfg, a); err != nil {
						t.Fatalf("after the strict parse: %v\n%s", err, text)
					}
				}
			})
		}
	}
}

// --- the whole run --------------------------------------------------------------------------

// TestInitDefaultRun: Enter at every question that has a default. The file loads, holds what was
// generated, is root:mooring 0640, and no secret is printed where it must not be.
func TestInitDefaultRun(t *testing.T) {
	fx := newInitFixture(t, initLines(defaultInitAnswers(t)...), initPassword, initPassword)
	code, all := fx.run()
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, all)
	}
	cfg := fx.load()
	if cfg.Auth.Username != "operator" || cfg.EncryptionKey != initKey || cfg.Auth.TOTPSecret != initTOTP || cfg.Edge.ACMEEmail != initEmail {
		t.Errorf("the file does not hold the answers: %+v", cfg.Auth)
	}
	if ok, err := crypto.VerifyPassword(cfg.Auth.PasswordHash, []byte(initPassword)); err != nil || !ok {
		t.Errorf("the password hash does not verify the password (%v)", err)
	}
	p, _, _, err := crypto.ParseArgon2(cfg.Auth.PasswordHash)
	if err != nil || p.Memory != crypto.DefaultArgon2Params.Memory || p.Time != crypto.DefaultArgon2Params.Time || p.Parallelism != crypto.DefaultArgon2Params.Parallelism {
		t.Errorf("argon2 parameters = %+v (%v), want hash-password's defaults", p, err)
	}
	if !slices.Equal(cfg.IPAllowlist, []string{"127.0.0.1/32", "::1/128"}) || cfg.Admin.Hostname != "" || cfg.Edge.BaseDomain != "" {
		t.Errorf("the default run is the SSH tunnel with no base domain; got allowlist %v hostname %q base %q", cfg.IPAllowlist, cfg.Admin.Hostname, cfg.Edge.BaseDomain)
	}

	fi, err := os.Lstat(fx.path)
	if err != nil {
		t.Fatal(err)
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o640 {
		t.Errorf("mode = %v, want a regular file 0640", fi.Mode())
	}
	if statT(t, fx.path).Nlink != 1 {
		t.Errorf("the installed file has %d names, want 1", statT(t, fx.path).Nlink)
	}
	if want := [][2]int{{os.Geteuid(), initGID}}; !slices.Equal(fx.chowns, want) {
		t.Errorf("chown calls = %v, want %v (root and the service's group)", fx.chowns, want)
	}
	if !slices.Equal(fx.synced, []string{fx.dir}) {
		t.Errorf("directories flushed = %v, want [%s]", fx.synced, fx.dir)
	}
	if l := leftovers(t, fx.dir); len(l) != 0 {
		t.Errorf("copies left behind: %v", l)
	}
	if !lockFree(t, fx.dir) {
		t.Error("the lock is still held")
	}

	out := fx.out.String()
	wantContains(t, "stdout", out,
		fx.path+" created",
		"encryption_key",
		"sudo mooring doctor",
		"sudo systemctl enable --now mooring",
		"ssh -L 9000:127.0.0.1:9000",
		"http://127.0.0.1:9000",
	)
	if strings.Contains(out, "fallocate") || strings.Contains(out, "swap") {
		t.Errorf("swap advice on a large host:\n%s", out)
	}
	wantContains(t, "terminal", fx.tty.String(), "Scan this with your authenticator app:", "otpauth://totp/Mooring:operator?secret="+initTOTP, "shown once")

	// Secrets: the password, its hash and the key are printed nowhere; the TOTP secret only on
	// the terminal.
	for name, text := range map[string]string{"stdout": out, "stderr": fx.errOut.String(), "terminal": fx.tty.String()} {
		for what, secret := range map[string]string{"password": initPassword, "encryption key": initKey, "password hash": cfg.Auth.PasswordHash} {
			if strings.Contains(text, secret) {
				t.Errorf("the %s is on %s", what, name)
			}
		}
		if name != "terminal" && strings.Contains(text, initTOTP) {
			t.Errorf("the TOTP secret is on %s", name)
		}
	}
}

// TestInitRefusals: the invocations that are refused before a question is asked.
func TestInitRefusals(t *testing.T) {
	t.Run("the file exists", func(t *testing.T) {
		fx := newInitFixture(t, initLines(defaultInitAnswers(t)...), initPassword, initPassword)
		if err := os.WriteFile(fx.path, []byte(editOld), 0o640); err != nil {
			t.Fatal(err)
		}
		code, all := fx.run()
		if code != 2 || !strings.Contains(all, fx.path+" already exists: edit it with sudo mooring config edit") {
			t.Fatalf("exit %d, want 2 and the pointer to config edit\n%s", code, all)
		}
		if got := mustRead(t, fx.path); got != editOld {
			t.Fatalf("the existing file was changed: %q", got)
		}
		if fx.tty.Len() != 0 {
			t.Errorf("a question was asked:\n%s", fx.tty)
		}
	})
	t.Run("a symlink is at the path", func(t *testing.T) {
		fx := newInitFixture(t, initLines(defaultInitAnswers(t)...), initPassword, initPassword)
		target := filepath.Join(fx.dir, "elsewhere.yaml")
		if err := os.Symlink(target, fx.path); err != nil {
			t.Fatal(err)
		}
		code, all := fx.run()
		if code != 2 || !strings.Contains(all, "already exists") {
			t.Fatalf("exit %d, want 2\n%s", code, all)
		}
		if _, err := os.Lstat(target); !errors.Is(err, fs.ErrNotExist) {
			t.Fatal("the file was written through the symlink")
		}
	})
	t.Run("not root", func(t *testing.T) {
		fx := newInitFixture(t, initLines(defaultInitAnswers(t)...), initPassword, initPassword)
		fx.w.euid = func() int { return 1000 }
		code, all := fx.run()
		if code != 2 || !strings.Contains(all, "config init needs root and a terminal (run: sudo mooring config init)") {
			t.Fatalf("exit %d, want 2 and the usage line\n%s", code, all)
		}
		wantContains(t, "refusal", all, "mooring gen-key", "mooring hash-password", "sudo mooring config edit")
		if _, err := os.Lstat(filepath.Join(fx.dir, configLockName)); !errors.Is(err, fs.ErrNotExist) {
			t.Error("a lock file was created by a refused run")
		}
		fx.mustNotExist()
	})
	t.Run("not a terminal", func(t *testing.T) {
		fx := newInitFixture(t, initLines(defaultInitAnswers(t)...), initPassword, initPassword)
		fx.w.interactive = func() bool { return false }
		code, all := fx.run()
		if code != 2 || !strings.Contains(all, "config init needs root and a terminal") {
			t.Fatalf("exit %d, want 2\n%s", code, all)
		}
		fx.mustNotExist()
	})
	t.Run("config edit holds the lock", func(t *testing.T) {
		fx := newInitFixture(t, initLines(defaultInitAnswers(t)...), initPassword, initPassword)
		held, err := lockConfigDir(fx.dir, fx.path)
		if err != nil {
			t.Fatal(err)
		}
		code, all := fx.run()
		held.Close()
		if code != 1 || !strings.Contains(all, "is already being edited") {
			t.Fatalf("exit %d, want 1 and the lock message\n%s", code, all)
		}
		if fx.tty.Len() != 0 {
			t.Errorf("a question was asked:\n%s", fx.tty)
		}
		fx.mustNotExist()
	})
	t.Run("the directory is writable by others", func(t *testing.T) {
		fx := newInitFixture(t, initLines(defaultInitAnswers(t)...), initPassword, initPassword)
		if err := os.Chmod(fx.dir, 0o777); err != nil {
			t.Fatal(err)
		}
		code, all := fx.run()
		if code != 1 || !strings.Contains(all, "must be owned by root and writable by root only") {
			t.Fatalf("exit %d, want 1 and the directory rule\n%s", code, all)
		}
		if _, err := os.Lstat(fx.path); !errors.Is(err, fs.ErrNotExist) {
			t.Fatal("written into an unsafe directory")
		}
	})
	t.Run("the directory is missing", func(t *testing.T) {
		fx := newInitFixture(t, initLines(defaultInitAnswers(t)...), initPassword, initPassword)
		fx.w.path = filepath.Join(fx.dir, "missing", "config.yaml")
		code, all := fx.run()
		if code != 1 || !strings.Contains(all, "does not exist") || !strings.Contains(all, "install -d") {
			t.Fatalf("exit %d, want 1 and the command that creates the directory\n%s", code, all)
		}
		if _, err := os.Lstat(filepath.Join(fx.dir, "missing")); !errors.Is(err, fs.ErrNotExist) {
			t.Fatal("the directory was created")
		}
	})
	t.Run("a stale copy of a killed run is removed", func(t *testing.T) {
		fx := newInitFixture(t, initLines(defaultInitAnswers(t)...), initPassword, initPassword)
		stale := filepath.Join(fx.dir, ".config.yaml.new-0011223344556677")
		if err := os.WriteFile(stale, []byte("encryption_key: old\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if code, all := fx.run(); code != 0 {
			t.Fatalf("exit %d\n%s", code, all)
		}
		if _, err := os.Lstat(stale); !errors.Is(err, fs.ErrNotExist) {
			t.Fatal("the stale copy is still there")
		}
	})
}

// TestInitStoppedAtAnyPrompt: the input ends (Ctrl-D, a closed terminal) at each prompt in turn.
// Nothing is written, whichever prompt it is.
func TestInitStoppedAtAnyPrompt(t *testing.T) {
	// The hostname run has the most prompts.
	lines := []string{"owner", "y", initCode(t), initEmail, "2", "mooring.example.com", "203.0.113.7", "apps.example.com"}
	// A complete run first: the cut-off runs below must differ from it only by where they stop.
	full := newInitFixture(t, initLines(lines...), initPassword, initPassword)
	if code, all := full.run(); code != 0 {
		t.Fatalf("the complete run: exit %d\n%s", code, all)
	}
	for n := 0; n < len(lines); n++ {
		t.Run(fmt.Sprintf("after %d answers", n), func(t *testing.T) {
			fx := newInitFixture(t, initLines(lines[:n]...), initPassword, initPassword)
			code, all := fx.run()
			if code != 1 || !strings.Contains(all, "stopped; "+fx.path+" was not created") {
				t.Fatalf("exit %d, want 1 and \"was not created\"\n%s", code, all)
			}
			fx.mustNotExist()
			if fx.restored == 0 {
				t.Error("the terminal was not put back")
			}
		})
	}
	// An unterminated last line is not an answer.
	t.Run("the input ends inside an answer", func(t *testing.T) {
		fx := newInitFixture(t, initLines(lines[:len(lines)-1]...)+"apps.example.com", initPassword, initPassword)
		if code, all := fx.run(); code != 1 {
			t.Fatalf("exit %d, want 1\n%s", code, all)
		}
		fx.mustNotExist()
	})
	for n := 0; n < 2; n++ {
		t.Run(fmt.Sprintf("after %d password entries", n), func(t *testing.T) {
			fx := newInitFixture(t, initLines(lines...), []string{initPassword, initPassword}[:n]...)
			code, all := fx.run()
			if code != 1 || !strings.Contains(all, "was not created") {
				t.Fatalf("exit %d, want 1\n%s", code, all)
			}
			fx.mustNotExist()
		})
	}
}

// TestInitTOTPConfirmation: the file is written only after one valid code, or an explicit skip
// after a failed one.
func TestInitTOTPConfirmation(t *testing.T) {
	good := initCode(t)
	bad := "000000"
	if bad == good {
		bad = "000001"
	}
	t.Run("never a valid code, no skip", func(t *testing.T) {
		fx := newInitFixture(t, initLines("", "", bad, bad, "abc", "", bad), initPassword, initPassword)
		code, all := fx.run()
		if code != 1 || !strings.Contains(all, "was not created") {
			t.Fatalf("exit %d, want 1\n%s", code, all)
		}
		fx.mustNotExist()
		if n := strings.Count(fx.tty.String(), "That code is not valid"); n != 5 {
			t.Errorf("%d refusals, want 5:\n%s", n, fx.tty)
		}
	})
	t.Run("a wrong code, then the right one", func(t *testing.T) {
		fx := newInitFixture(t, initLines("", "", bad, good, initEmail, "", ""), initPassword, initPassword)
		if code, all := fx.run(); code != 0 {
			t.Fatalf("exit %d\n%s", code, all)
		}
		if got := fx.load().Auth.TOTPSecret; got != initTOTP {
			t.Fatalf("totp_secret = %q", got)
		}
	})
	t.Run("a code with a space in it", func(t *testing.T) {
		fx := newInitFixture(t, initLines("", "", good[:3]+" "+good[3:], initEmail, "", ""), initPassword, initPassword)
		if code, all := fx.run(); code != 0 {
			t.Fatalf("exit %d\n%s", code, all)
		}
	})
	t.Run("a code from another time is refused", func(t *testing.T) {
		old, err := crypto.GenerateTOTPCode(initTOTP, initNow.Add(-10*time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		if old == good {
			t.Skip("the two codes collide")
		}
		// The answers that would follow an accepted code are there: accepting it writes the file.
		fx := newInitFixture(t, initLines("", "", old, initEmail, "", ""), initPassword, initPassword)
		if code, _ := fx.run(); code != 1 {
			t.Fatalf("exit %d, want 1: an old code was accepted", code)
		}
		fx.mustNotExist()
	})
	t.Run("skip is offered only after a failed code", func(t *testing.T) {
		// The first "skip" is a wrong code; the second one skips.
		fx := newInitFixture(t, initLines("", "", "skip", "skip", initEmail, "", ""), initPassword, initPassword)
		if code, all := fx.run(); code != 0 {
			t.Fatalf("exit %d\n%s", code, all)
		}
		cfg := fx.load()
		if cfg.Auth.TOTPSecret != "" {
			t.Fatalf("totp_secret = %q after a skip", cfg.Auth.TOTPSecret)
		}
		if strings.Contains(mustRead(t, fx.path), initTOTP) {
			t.Fatal("the skipped secret is in the file")
		}
		tty := fx.tty.String()
		first := strings.Index(tty, "Code from the app")
		if first < 0 || strings.Contains(tty[first:first+strings.Index(tty[first:], "\n")], "skip") {
			t.Errorf("the first code prompt already offers skip:\n%s", tty)
		}
		wantContains(t, "terminal", tty, `or "skip"`, "Two-factor sign-in is off")
	})
	t.Run("answered no", func(t *testing.T) {
		fx := newInitFixture(t, initLines("", "n", initEmail, "", ""), initPassword, initPassword)
		if code, all := fx.run(); code != 0 {
			t.Fatalf("exit %d\n%s", code, all)
		}
		if got := fx.load().Auth.TOTPSecret; got != "" {
			t.Fatalf("totp_secret = %q", got)
		}
		if strings.Contains(fx.tty.String(), "otpauth://") {
			t.Error("a secret was shown although two-factor was declined")
		}
	})
}

// TestInitRendererBug: a file serve would refuse, or one that does not hold the answers, is never
// installed.
func TestInitRendererBug(t *testing.T) {
	bugs := map[string]func(a initAnswers) (string, error){
		"an unknown key": func(a initAnswers) (string, error) {
			text, err := renderInitConfig(a)
			return text + "no_such_key: 1\n", err
		},
		"a missing required key": func(a initAnswers) (string, error) {
			text, err := renderInitConfig(a)
			return strings.Replace(text, "  acme_ca:", "  # acme_ca:", 1), err
		},
		"not YAML": func(a initAnswers) (string, error) { return "auth: [unclosed\n", nil },
		"another value than the answer": func(a initAnswers) (string, error) {
			a.Username = "someone-else"
			return renderInitConfig(a)
		},
		"an extra allowlist entry": func(a initAnswers) (string, error) {
			a.Allow = append(a.Allow, "198.51.100.9")
			return renderInitConfig(a)
		},
		"a scan turned off": func(a initAnswers) (string, error) {
			text, err := renderInitConfig(a)
			return text + "server:\n  image_scan_enabled: false\n", err
		},
		"an error": func(a initAnswers) (string, error) { return "", errors.New("boom") },
	}
	for name, bug := range bugs {
		t.Run(name, func(t *testing.T) {
			fx := newInitFixture(t, initLines(defaultInitAnswers(t)...), initPassword, initPassword)
			fx.w.render = bug
			code, all := fx.run()
			if code != 1 || !strings.Contains(all, "nothing was written") {
				t.Fatalf("exit %d, want 1 and \"nothing was written\"\n%s", code, all)
			}
			fx.mustNotExist()
			for what, secret := range map[string]string{"password": initPassword, "encryption key": initKey} {
				if strings.Contains(fx.out.String()+fx.errOut.String(), secret) {
					t.Errorf("the %s is in the refusal", what)
				}
			}
			if strings.Contains(fx.out.String()+fx.errOut.String(), initTOTP) {
				t.Error("the TOTP secret is in the refusal")
			}
		})
	}
}

// TestInitDoesNotReplace: a file that appears at the path after the wizard checked is kept.
func TestInitDoesNotReplace(t *testing.T) {
	const theirs = "# someone else's file\n"
	fx := newInitFixture(t, initLines(defaultInitAnswers(t)...), initPassword, initPassword)
	fx.w.hook = func(stage string) {
		if stage == "before-install" {
			if err := os.WriteFile(fx.path, []byte(theirs), 0o640); err != nil {
				t.Error(err)
			}
		}
	}
	code, all := fx.run()
	if code != 1 || !strings.Contains(all, "it was not overwritten") {
		t.Fatalf("exit %d, want 1 and \"it was not overwritten\"\n%s", code, all)
	}
	if got := mustRead(t, fx.path); got != theirs {
		t.Fatalf("the other file was replaced: %q", got)
	}
	if l := leftovers(t, fx.dir); len(l) != 0 {
		t.Fatalf("copies left behind: %v", l)
	}
	if strings.Contains(fx.out.String(), "created") {
		t.Errorf("\"created\" printed for a file that was not:\n%s", fx.out)
	}
	// A symlink placed there is not written through either.
	fx2 := newInitFixture(t, initLines(defaultInitAnswers(t)...), initPassword, initPassword)
	target := filepath.Join(fx2.dir, "target.yaml")
	fx2.w.hook = func(stage string) {
		if stage == "before-install" {
			if err := os.Symlink(target, fx2.path); err != nil {
				t.Error(err)
			}
		}
	}
	if code, all := fx2.run(); code != 1 {
		t.Fatalf("exit %d, want 1\n%s", code, all)
	}
	if _, err := os.Lstat(target); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("the file was written through a symlink")
	}
}

// TestInitWithoutTheServiceGroup: no mooring group yet: a root-only file and the note that says
// what to run later.
func TestInitWithoutTheServiceGroup(t *testing.T) {
	fx := newInitFixture(t, initLines(defaultInitAnswers(t)...), initPassword, initPassword)
	fx.w.groupID = func(string) (int, bool) { return 0, false }
	if code, all := fx.run(); code != 0 {
		t.Fatalf("exit %d\n%s", code, all)
	}
	fi, err := os.Lstat(fx.path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %#o, want 0600", fi.Mode().Perm())
	}
	if want := [][2]int{{os.Geteuid(), os.Getegid()}}; !slices.Equal(fx.chowns, want) {
		t.Errorf("chown calls = %v, want %v", fx.chowns, want)
	}
	wantContains(t, "stdout", fx.out.String(), `this host has no "mooring" group`, "sudo chgrp mooring "+fx.path+" && sudo chmod 0640 "+fx.path)
}

// TestInitChownFails: a file that could not be given to the service's group is not installed.
func TestInitChownFails(t *testing.T) {
	fx := newInitFixture(t, initLines(defaultInitAnswers(t)...), initPassword, initPassword)
	fx.w.chown = func(*os.File, int, int) error { return errors.New("chown: not permitted") }
	code, all := fx.run()
	if code != 1 || !strings.Contains(all, "was not created") {
		t.Fatalf("exit %d, want 1\n%s", code, all)
	}
	fx.mustNotExist()
}

// TestInitServeRefusalWarning: the check config edit runs after an install runs here too.
func TestInitServeRefusalWarning(t *testing.T) {
	fx := newInitFixture(t, initLines(defaultInitAnswers(t)...), initPassword, initPassword)
	var asked []string
	fx.w.serveRefusal = func(path string) error {
		asked = append(asked, path)
		return errors.New("group is not mooring")
	}
	if code, all := fx.run(); code != 0 {
		t.Fatalf("exit %d\n%s", code, all)
	}
	if !slices.Equal(asked, []string{fx.path}) {
		t.Fatalf("the check ran for %v, want the installed file once", asked)
	}
	wantContains(t, "stdout", fx.out.String(), "warning: mooring serve will not start with "+fx.path, permsFixCommand(fx.path))
}

// TestInitSmallHost: under 2 GiB of RAM and swap the file says so and the swap commands are
// printed; nothing is run.
func TestInitSmallHost(t *testing.T) {
	const mib = 1 << 20
	cases := []struct {
		name      string
		ram, swap uint64
		ok        bool
		small     bool
		gate      bool // under the write-plane floor
	}{
		{"1 GiB, no swap", 1024 * mib, 0, true, true, false},
		{"512 MiB, no swap", 512 * mib, 0, true, true, true},
		{"1 GiB and 512 MiB of swap", 1024 * mib, 512 * mib, true, true, false},
		{"1 GiB and 1 GiB of swap", 1024 * mib, 1024 * mib, true, false, false},
		{"4 GiB", 4096 * mib, 0, true, false, false},
		{"unknown", 0, 0, false, false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fx := newInitFixture(t, initLines(defaultInitAnswers(t)...), initPassword, initPassword)
			fx.w.mem = func() (uint64, uint64, bool) { return c.ram, c.swap, c.ok }
			if code, all := fx.run(); code != 0 {
				t.Fatalf("exit %d\n%s", code, all)
			}
			cfg := fx.load()
			text := mustRead(t, fx.path)
			assertSmallHostLines(t, text, cfg, c.small)
			out := fx.out.String()
			swapLines := []string{
				"  sudo fallocate -l 2G /swapfile\n",
				"  sudo chmod 600 /swapfile\n",
				"  sudo mkswap /swapfile\n",
				"  sudo swapon /swapfile\n",
				"  echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab\n",
			}
			for _, l := range swapLines {
				if strings.Contains(out, l) != c.small {
					t.Errorf("swap command %q printed = %v, want %v\n%s", strings.TrimSpace(l), !c.small, c.small, out)
				}
			}
			if c.small && !strings.Contains(out, "They are not run for you") {
				t.Errorf("the output does not say the commands are only printed:\n%s", out)
			}
			if strings.Contains(out, "deploys are disabled") != c.gate {
				t.Errorf("write-plane notice printed = %v, want %v\n%s", !c.gate, c.gate, out)
			}
			if c.small {
				wantContains(t, "stdout", out, fmt.Sprintf("%d MiB", (c.ram+c.swap)/mib))
			}
		})
	}
}

// TestInitPasswordPrompts: a short password and a mismatch are asked again; the hash is of the
// password that was confirmed.
func TestInitPasswordPrompts(t *testing.T) {
	const short = "elevenchars" // 11
	fx := newInitFixture(t, initLines(defaultInitAnswers(t)...),
		short,                          // too short: no confirmation asked
		initPassword, "x"+initPassword, // mismatch
		"twelve chars", "twelve chars", // 12: accepted
	)
	if code, all := fx.run(); code != 0 {
		t.Fatalf("exit %d\n%s", code, all)
	}
	if len(fx.secrets) != 0 {
		t.Fatalf("%d password entries were not read", len(fx.secrets))
	}
	cfg := fx.load()
	if ok, _ := crypto.VerifyPassword(cfg.Auth.PasswordHash, []byte("twelve chars")); !ok {
		t.Fatal("the hash is not of the confirmed password")
	}
	if len(fx.hashes) != 1 {
		t.Errorf("%d passwords were hashed, want only the confirmed one", len(fx.hashes))
	}
	tty := fx.tty.String()
	wantContains(t, "terminal", tty, "The password must be at least 12 characters.", "The passwords do not match.")
	if n := strings.Count(tty, "Confirm password: "); n != 2 {
		t.Errorf("%d confirmations asked, want 2 (none after a short password)\n%s", n, tty)
	}
	for _, pw := range []string{short, initPassword, "twelve chars"} {
		if strings.Contains(tty+fx.out.String()+fx.errOut.String(), pw) {
			t.Errorf("the password %q was printed", pw)
		}
	}
}

// TestInitUsername: the default, and what is asked again.
func TestInitUsername(t *testing.T) {
	rest := defaultInitAnswers(t)[1:]
	t.Run("asked again", func(t *testing.T) {
		answers := append([]string{"up\x1b[A", "two\twords", strings.Repeat("u", 65), "\xff\xfe", "deploy@Team-1"}, rest...)
		fx := newInitFixture(t, initLines(answers...), initPassword, initPassword)
		if code, all := fx.run(); code != 0 {
			t.Fatalf("exit %d\n%s", code, all)
		}
		if got := fx.load().Auth.Username; got != "deploy@Team-1" {
			t.Fatalf("username = %q", got)
		}
		if n := strings.Count(fx.tty.String(), "Owner username [operator]: "); n != 5 {
			t.Errorf("asked %d times, want 5\n%s", n, fx.tty)
		}
		if strings.Contains(fx.tty.String(), "\x1b[A") {
			t.Error("a refused answer was echoed with its escape sequence")
		}
		wantContains(t, "terminal", fx.tty.String(), "otpauth://totp/Mooring:deploy@Team-1?secret=")
	})
	for _, bad := range []string{"a\x00b", "a\nb", "a\x7fb", "\u202eevil", "\u2028", strings.Repeat("é", 33)} {
		if validInitUsername(bad) == nil {
			t.Errorf("username %q accepted", bad)
		}
	}
	for _, good := range []string{"operator", "o", "josé", "a b", "x: y #", strings.Repeat("u", 64)} {
		if err := validInitUsername(good); err != nil {
			t.Errorf("username %q refused: %v", good, err)
		}
	}
	if validInitUsername("") == nil {
		t.Error("an empty username accepted (auth.username is required)")
	}
}

// TestInitEmail: the address is required and asked again until it looks like one.
func TestInitEmail(t *testing.T) {
	answers := []string{"", "n", "", "not-an-address", "two words@example.com", "a@b", "x\x1b@example.com", initEmail, "", ""}
	fx := newInitFixture(t, initLines(answers...), initPassword, initPassword)
	if code, all := fx.run(); code != 0 {
		t.Fatalf("exit %d\n%s", code, all)
	}
	if got := fx.load().Edge.ACMEEmail; got != initEmail {
		t.Fatalf("acme_email = %q", got)
	}
	if n := strings.Count(fx.tty.String(), "Email address for"); n != 6 {
		t.Errorf("asked %d times, want 6\n%s", n, fx.tty)
	}
}

// TestInitDashboardHostname: the hostname path asks for the allowlist, keeps the loopback
// entries, and applies the config's own rules to each answer.
func TestInitDashboardHostname(t *testing.T) {
	head := []string{"", "n", initEmail}
	t.Run("the detected address is proposed and accepted with Enter", func(t *testing.T) {
		fx := newInitFixture(t, initLines(append(head, "2", "Mooring.Example.com", "", "apps.example.com")...), initPassword, initPassword)
		fx.w.detectIP = func() string { return "203.0.113.7" }
		if code, all := fx.run(); code != 0 {
			t.Fatalf("exit %d\n%s", code, all)
		}
		cfg := fx.load()
		if cfg.Admin.Hostname != "mooring.example.com" || cfg.Edge.BaseDomain != "apps.example.com" {
			t.Errorf("hostname %q base %q", cfg.Admin.Hostname, cfg.Edge.BaseDomain)
		}
		if want := []string{"127.0.0.1/32", "::1/128", "203.0.113.7"}; !slices.Equal(cfg.IPAllowlist, want) {
			t.Errorf("ip_allowlist = %v, want %v", cfg.IPAllowlist, want)
		}
		wantContains(t, "terminal", fx.tty.String(), "[203.0.113.7]")
		wantContains(t, "stdout", fx.out.String(), "https://mooring.example.com", "ssh -L 9000:127.0.0.1:9000")
	})
	t.Run("the detected address can be replaced", func(t *testing.T) {
		fx := newInitFixture(t, initLines(append(head, "2", "mooring.example.com", "198.51.100.4, 2001:db8::/48", "")...), initPassword, initPassword)
		fx.w.detectIP = func() string { return "203.0.113.7" }
		if code, all := fx.run(); code != 0 {
			t.Fatalf("exit %d\n%s", code, all)
		}
		if got, want := fx.load().IPAllowlist, []string{"127.0.0.1/32", "::1/128", "198.51.100.4", "2001:db8::/48"}; !slices.Equal(got, want) {
			t.Errorf("ip_allowlist = %v, want %v", got, want)
		}
	})
	t.Run("nothing detected: asked, and asked again", func(t *testing.T) {
		answers := append(head, "2", "mooring.example.com",
			"",                  // nothing to accept
			"not-an-ip",         // the config's message
			"203.0.113.7/33",    // not a CIDR
			"0.0.0.0/0",         // refused with the config's reason
			"203.0.113.7, ::/0", // one bad entry refuses the answer
			"203.0.113.7",
			"")
		fx := newInitFixture(t, initLines(answers...), initPassword, initPassword)
		if code, all := fx.run(); code != 0 {
			t.Fatalf("exit %d\n%s", code, all)
		}
		if got, want := fx.load().IPAllowlist, []string{"127.0.0.1/32", "::1/128", "203.0.113.7"}; !slices.Equal(got, want) {
			t.Errorf("ip_allowlist = %v, want %v", got, want)
		}
		tty := fx.tty.String()
		if n := strings.Count(tty, "allowed to open the dashboard"); n != 6 {
			t.Errorf("asked %d times, want 6\n%s", n, tty)
		}
		wantContains(t, "terminal", tty,
			"must be an IP address or a CIDR (203.0.113.7, 203.0.113.0/24)",
			"admin exposure with a catch-all ip_allowlist (an entry ending in /0) puts the login on the open internet")
		if strings.Contains(tty, "not-an-ip") {
			t.Error("a refused answer was echoed")
		}
	})
	t.Run("a hostname the config refuses is asked again; blank goes back to the tunnel", func(t *testing.T) {
		fx := newInitFixture(t, initLines(append(head, "2", "no dots", "-bad-.example.com", "", "")...), initPassword, initPassword)
		if code, all := fx.run(); code != 0 {
			t.Fatalf("exit %d\n%s", code, all)
		}
		cfg := fx.load()
		if cfg.Admin.Hostname != "" || !slices.Equal(cfg.IPAllowlist, []string{"127.0.0.1/32", "::1/128"}) {
			t.Errorf("hostname %q allowlist %v, want the tunnel", cfg.Admin.Hostname, cfg.IPAllowlist)
		}
		if n := strings.Count(fx.tty.String(), "Dashboard hostname"); n != 3 {
			t.Errorf("asked %d times, want 3\n%s", n, fx.tty)
		}
		wantContains(t, "terminal", fx.tty.String(), "not a valid FQDN")
	})
	t.Run("the base domain can't be the dashboard's hostname", func(t *testing.T) {
		fx := newInitFixture(t, initLines(append(head, "2", "mooring.example.com", "203.0.113.7", "mooring.example.com", "*.example.com", "example.com")...), initPassword, initPassword)
		if code, all := fx.run(); code != 0 {
			t.Fatalf("exit %d\n%s", code, all)
		}
		if got := fx.load().Edge.BaseDomain; got != "example.com" {
			t.Fatalf("base_domain = %q", got)
		}
		wantContains(t, "terminal", fx.tty.String(), "admin must be a subdomain", "edge.base_domain: must be a valid FQDN with no wildcards")
	})
	t.Run("an answer that is neither 1 nor 2 is asked again", func(t *testing.T) {
		fx := newInitFixture(t, initLines(append(head, "3", "hostname", "1", "")...), initPassword, initPassword)
		if code, all := fx.run(); code != 0 {
			t.Fatalf("exit %d\n%s", code, all)
		}
		if fx.load().Admin.Hostname != "" {
			t.Fatal("a hostname was set")
		}
	})
}

// TestInitInterrupted: a signal at a prompt puts the terminal back, writes nothing, says so and
// exits 1; and nothing is installed once a signal was taken.
func TestInitInterrupted(t *testing.T) {
	t.Run("at a prompt", func(t *testing.T) {
		fx := newInitFixture(t, "")
		fx.w.in = bufio.NewReader(readerFunc(func([]byte) (int, error) {
			fx.w.interrupt()
			return 0, io.EOF
		}))
		fx.run()
		if !slices.Equal(fx.exits, []int{1}) {
			t.Fatalf("exit calls = %v, want [1]", fx.exits)
		}
		wantContains(t, "stderr", fx.errOut.String(), "mooring config: interrupted; "+fx.path+" was not created")
		if fx.restoredAtExit == 0 {
			t.Error("the terminal was not put back before the process ended")
		}
		if !fx.lockFreeAtExit {
			t.Error("the lock was still held when the process ended")
		}
		fx.mustNotExist()
	})
	t.Run("at the password prompt", func(t *testing.T) {
		fx := newInitFixture(t, initLines(defaultInitAnswers(t)...))
		fx.w.readSecret = func(string) (string, error) {
			fx.w.interrupt()
			return "", errors.New("interrupted system call")
		}
		fx.run()
		if !slices.Equal(fx.exits, []int{1}) {
			t.Fatalf("exit calls = %v, want [1]", fx.exits)
		}
		if fx.restoredAtExit == 0 {
			t.Error("the terminal's echo was not put back before the process ended")
		}
		fx.mustNotExist()
	})
	t.Run("between the last answer and the install", func(t *testing.T) {
		fx := newInitFixture(t, initLines(defaultInitAnswers(t)...), initPassword, initPassword)
		fx.w.render = func(a initAnswers) (string, error) {
			fx.w.interrupt()
			return renderInitConfig(a)
		}
		code, all := fx.run()
		if code != 1 || !slices.Equal(fx.exits, []int{1}) {
			t.Fatalf("exit %d, exit calls %v; want 1 and [1]\n%s", code, fx.exits, all)
		}
		fx.mustNotExist()
	})
	t.Run("after the install the run finishes", func(t *testing.T) {
		fx := newInitFixture(t, initLines(defaultInitAnswers(t)...), initPassword, initPassword)
		fx.w.hook = func(stage string) {
			if stage == "after-install" {
				go fx.w.interrupt() // it waits for the install, as the handler does
			}
		}
		code, all := fx.run()
		if code != 0 {
			t.Fatalf("exit %d\n%s", code, all)
		}
		fx.load()
		// The handler may still be waiting for the lock run() held; it must not claim the
		// file was not created.
		deadline := time.Now().Add(5 * time.Second)
		for !fx.w.interruptHandled() && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if strings.Contains(fx.errOut.String(), "was not created") {
			t.Fatalf("\"was not created\" printed for a file that was:\n%s", fx.errOut)
		}
		wantContains(t, "stdout", fx.out.String(), "sudo systemctl enable --now mooring")
	})
}

type readerFunc func(p []byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// TestDetectClientIP: where the proposed allowlist address comes from.
func TestDetectClientIP(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	const whoM = "ubuntu   pts/0        2026-11-25 10:12 (203.0.113.7)\n"
	cases := []struct {
		name string
		env  map[string]string
		who  map[string]string // by arguments
		want string
	}{
		{"SSH_CONNECTION", map[string]string{"SSH_CONNECTION": "203.0.113.7 51000 198.51.100.1 22"}, nil, "203.0.113.7"},
		{"SSH_CLIENT", map[string]string{"SSH_CLIENT": "2001:db8::7 51000 22"}, nil, "2001:db8::7"},
		{"SSH_CONNECTION wins", map[string]string{"SSH_CONNECTION": "203.0.113.7 1 198.51.100.1 22", "SSH_CLIENT": "203.0.113.9 1 22"}, nil, "203.0.113.7"},
		{"an IPv4-mapped address is the IPv4 one", map[string]string{"SSH_CONNECTION": "::ffff:203.0.113.7 1 ::ffff:198.51.100.1 22"}, nil, "203.0.113.7"},
		{"not an address", map[string]string{"SSH_CONNECTION": "$(reboot) 1 2 3", "SSH_CLIENT": "host.example.com 1 22"}, nil, ""},
		{"a zone is refused", map[string]string{"SSH_CLIENT": "fe80::1%eth0 1 22"}, nil, ""},
		{"loopback is not proposed", map[string]string{"SSH_CLIENT": "127.0.0.1 1 22"}, nil, ""},
		{"who -m under sudo", nil, map[string]string{"-m": whoM}, "203.0.113.7"},
		{"who -m with an IPv6 address", nil, map[string]string{"-m": "root pts/1 2026-11-25 10:12 (2001:db8::7)\n"}, "2001:db8::7"},
		{"who -m with a hostname", nil, map[string]string{"-m": "root pts/1 2026-11-25 10:12 (laptop.example.com)\n"}, ""},
		{"who -m on a console", nil, map[string]string{"-m": "root tty1 2026-11-25 10:12\n"}, ""},
		{"who -m with two lines", nil, map[string]string{"-m": whoM + "x pts/9 2026-11-25 10:12 (203.0.113.9)\n"}, ""},
		{"the sudo user's one session", map[string]string{"SUDO_USER": "ubuntu"}, map[string]string{"": "other pts/3 2026-11-25 09:00 (198.51.100.50)\n" + whoM}, "203.0.113.7"},
		{"the sudo user's sessions from one address", map[string]string{"SUDO_USER": "ubuntu"}, map[string]string{"": whoM + "ubuntu   pts/4        2026-11-25 10:15 (203.0.113.7)\n"}, "203.0.113.7"},
		{"the sudo user's sessions from two addresses", map[string]string{"SUDO_USER": "ubuntu"}, map[string]string{"": whoM + "ubuntu   pts/4        2026-11-25 10:15 (203.0.113.8)\n"}, ""},
		{"no sudo user: other people's sessions are not used", nil, map[string]string{"": whoM}, ""},
		{"a user name that is a prefix of another", map[string]string{"SUDO_USER": "ubu"}, map[string]string{"": whoM}, ""},
		{"nothing", nil, nil, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := detectClientIP(env(c.env), func(args ...string) string { return c.who[strings.Join(args, " ")] })
			if got != c.want {
				t.Fatalf("detected %q, want %q", got, c.want)
			}
		})
	}
}

// TestCmdConfigInitArguments: the command's own argument handling (the tests' user is not root,
// so nothing can be written).
func TestCmdConfigInitArguments(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("runs as an unprivileged user")
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	for _, args := range [][]string{{"--config", path}, {"--config", path, "extra"}, {"--no-such-flag"}} {
		err := cmdConfigInit(args)
		var w bytes.Buffer
		if code := exitStatus("config", err, &w); code != 2 {
			t.Errorf("config init %v: exit %d, want 2 (%v)", args, code, err)
		}
	}
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("a file was written")
	}
}

// TestInitPackagingText: the package's first-run text names the wizard, and the shipped example
// starts with the same schema line and has the keys the wizard writes.
func TestInitPackagingText(t *testing.T) {
	post, err := os.ReadFile("../../deploy/nfpm/postinstall.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(post), "sudo mooring config init") {
		t.Error("postinstall.sh: the first-run text does not name `sudo mooring config init`")
	}
	example, err := os.ReadFile("../../deploy/nfpm/config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	text, err := renderInitConfig(initAnswersFor(true, true, true, true))
	if err != nil {
		t.Fatal(err)
	}
	first, _, _ := strings.Cut(text, "\n")
	if exFirst, _, _ := strings.Cut(string(example), "\n"); exFirst != first {
		t.Errorf("the example's first line is %q, want the wizard's %q", exFirst, first)
	}
	// Every key the wizard writes is in the example, live or as a comment.
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "# "))
		key, _, ok := strings.Cut(line, ":")
		if !ok || strings.ContainsAny(key, " -\"$") || key == "" {
			continue
		}
		if !strings.Contains(string(example), key+":") {
			t.Errorf("the wizard writes %q; the example config has no such key", key)
		}
	}
}
