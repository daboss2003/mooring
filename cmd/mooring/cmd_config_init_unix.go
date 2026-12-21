//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/term"
	"gopkg.in/yaml.v3"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/crypto"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/hostmon"
	"github.com/daboss2003/mooring/internal/yamldiag"
)

// cmd_config_init_unix.go is `mooring config init`: a few questions on the terminal, then a first
// config.yaml that serve accepts. It generates what the operator used to paste in by hand (the
// encryption key, the password hash, the TOTP secret) and never replaces a file:
//
//   - root, on a terminal; the questions and the TOTP secret go to /dev/tty, never to stdout;
//   - nothing is created before the last answer; a signal or the end of input writes nothing;
//   - the text that is installed has passed serve's parser and holds exactly the answers;
//   - the install is config edit's (its directory rule, its lock, a private file in the same
//     directory, owner and group before the mode, flushed), put in place with link(2), which
//     fails when anything is at the path.

const (
	// initSchemaLine makes editors with the YAML language server check and complete the file.
	initSchemaLine = "# yaml-language-server: $schema=https://daboss2003.github.io/mooring/schema/config.schema.json"
	// initACMECA is Let's Encrypt's production directory, the issuer written without asking.
	initACMECA = "https://acme-v02.api.letsencrypt.org/directory"
	// initSmallHostBytes: below this much RAM and swap together the small-server lines are written.
	initSmallHostBytes = 2 << 30
	// initMaxUsername bounds the owner's username (bytes).
	initMaxUsername = 64
	// initTOTPIssuer is the name the authenticator app shows, as gen-totp's default.
	initTOTPIssuer = "Mooring"
)

// initLoopback are the allowlist entries the SSH tunnel arrives from; always written.
var initLoopback = []string{"127.0.0.1/32", "::1/128"}

// initAnswers is everything the file is rendered from.
type initAnswers struct {
	Username      string
	EncryptionKey string
	PasswordHash  string
	TOTPSecret    string // "": no two-factor sign-in
	ACMEEmail     string
	AdminHostname string   // "": the dashboard is reached through an SSH tunnel
	Allow         []string // ip_allowlist entries after the loopback ones
	BaseDomain    string   // "": none
	SmallHost     bool     // under initSmallHostBytes of RAM and swap
	MemMiB        uint64   // RAM and swap together, for the comment (SmallHost only)
}

func cmdConfigInit(args []string) error {
	fs := flag.NewFlagSet("config init", flag.ContinueOnError)
	path := fs.String("config", config.DefaultPath, "path of the config.yaml to write")
	if err := fs.Parse(args); err != nil {
		return &exitError{code: 2, err: err, printed: true}
	}
	if fs.NArg() > 0 {
		return usageError("config init takes no arguments (got %q)", fs.Arg(0))
	}
	// Intentional: the questions are asked on /dev/tty, as hash-password does, so nothing secret
	// reaches a redirected stdout. stdin must be the terminal too: piped answers are refused.
	tty, terr := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	w := &configInit{
		path:       *path,
		tty:        io.Discard,
		in:         bufio.NewReader(strings.NewReader("")),
		out:        os.Stdout,
		errOut:     os.Stderr,
		readSecret: readSecretTTY,
		euid:       os.Geteuid,
		interactive: func() bool {
			return terr == nil && term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(tty.Fd()))
		},
		now:     time.Now,
		newKey:  newEncryptionKey,
		newTOTP: crypto.GenerateTOTPSecret,
		hashPassword: func(pw string) (string, error) {
			return hashOwnerPassword(pw, defaultArgon2MemMiB)
		},
		mem:          hostMemory,
		groupID:      lookupGroupID,
		detectIP:     func() string { return detectClientIP(os.Getenv, runWho) },
		render:       renderInitConfig,
		chown:        chownFile,
		syncDir:      syncDir,
		serveRefusal: servePermsRefusal,
		exit:         os.Exit,
	}
	if terr == nil {
		defer tty.Close()
		w.tty, w.in = tty, bufio.NewReader(tty)
		w.saveTerm = func() func() {
			fd := int(tty.Fd())
			st, err := term.GetState(fd)
			if err != nil {
				return func() {}
			}
			return func() { _ = term.Restore(fd, st) }
		}
	}
	stop := w.watchSignals()
	defer stop()
	err := w.run()
	if w.wasInterrupted() && !w.wasInstalled() {
		// Intentional: the signal handler ends the process, after the terminal is back, with the
		// one message that is true; returning here would race it.
		select {}
	}
	return err
}

// hostMemory is the host's RAM and swap in bytes (ok=false: unknown, as on a non-Linux system).
func hostMemory() (ram, swap uint64, ok bool) {
	s, err := hostmon.New("/").Sample()
	if err != nil || s.MemTotal == 0 {
		return 0, 0, false
	}
	return s.MemTotal, s.SwapTotal, true
}

// configInit is one `config init` run. The terminal, the uid gate, the clock, the generators, the
// memory reader, the group lookup and chown are injected so the wizard is tested without root or
// a terminal.
type configInit struct {
	path string

	tty        io.Writer     // the terminal: questions, the TOTP secret and its QR code
	in         *bufio.Reader // the terminal: answers
	readSecret func(prompt string) (string, error)
	out        io.Writer // stdout: what was done and what to do next; never a secret
	errOut     io.Writer // stderr: the signal handler's message

	euid         func() int
	interactive  func() bool
	now          func() time.Time
	newKey       func() string
	newTOTP      func() (string, error)
	hashPassword func(pw string) (string, error)
	// mem is the host's RAM and swap in bytes (ok=false: unknown).
	mem      func() (ram, swap uint64, ok bool)
	groupID  func(name string) (gid int, ok bool)
	detectIP func() string // the address this session comes from ("": unknown)
	render   func(initAnswers) (string, error)
	chown    func(f *os.File, uid, gid int) error
	syncDir  func(dir string) error
	// serveRefusal: why serve refuses the installed file for its owner or mode (nil func: not asked).
	serveRefusal func(path string) error
	// saveTerm remembers the terminal's settings and returns what puts them back (nil: nothing to do).
	saveTerm func() (restore func())
	exit     func(code int)     // ends the process after a signal
	hook     func(stage string) // tests: "before-install", "after-install"

	mu          sync.Mutex
	temp        string // the file being installed, to remove on the way out
	lock        *os.File
	installed   bool
	interrupted bool // a signal said to stop: nothing is created from then on
	handled     bool // the signal's handler finished
	restoreTerm func()
}

// errInitStopped ends the run when the input ended at a question.
func (w *configInit) errInitStopped() error {
	return &exitError{code: 1, err: fmt.Errorf("stopped; %s was not created", w.path)}
}

func (w *configInit) wasInterrupted() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.interrupted
}

func (w *configInit) wasInstalled() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.installed
}

func (w *configInit) interruptHandled() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.handled
}

func (w *configInit) run() error {
	if w.euid() != 0 || !w.interactive() {
		return usageError("config init needs root and a terminal (run: sudo mooring config init). " +
			"It takes no answers from arguments, the environment or a pipe. To write the file without it: " +
			"sudo mooring config edit starts from the example; fill in the output of mooring gen-key, mooring hash-password and mooring gen-totp")
	}
	path, err := filepath.Abs(w.path)
	if err != nil {
		return err
	}
	w.path = path
	dir, base := filepath.Dir(path), filepath.Base(path)
	// Intentional: lstat. A symlink at the path, even a dangling one, is something that exists.
	if _, err := os.Lstat(path); err == nil {
		return w.errExists()
	}
	if err := checkEditDir(dir); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%s does not exist (the packages create it). Create it, then run config init again:\n  sudo install -d -m 0750 %s && sudo chgrp %s %s", dir, dir, configGroup, dir)
		}
		return err
	}
	// config edit's lock: a running config edit is refused here as a second config edit is.
	lock, err := lockConfigDir(dir, path)
	if err != nil {
		return err
	}
	w.mu.Lock()
	w.lock = lock
	w.mu.Unlock()
	defer w.cleanup()
	// As config edit does under the lock: copies a killed run left behind hold secrets.
	removeStaleCopies(dir, base)
	// A config edit that held the lock a moment ago may have created the file.
	if _, err := os.Lstat(path); err == nil {
		return w.errExists()
	}
	if w.saveTerm != nil {
		restore := w.saveTerm()
		w.mu.Lock()
		w.restoreTerm = restore
		w.mu.Unlock()
		defer restore()
	}

	a, err := w.ask()
	if err != nil {
		return err
	}
	text, err := w.render(a)
	if err == nil {
		err = checkInitConfig(text, a, path)
	}
	if err != nil {
		// Intentional: the refusal is the diagnostics' text, which shows no value from the file.
		return fmt.Errorf("config init produced a file that is refused (a bug in mooring); nothing was written.\n%s", strings.TrimRight(refusalText(err), "\n"))
	}
	uid, gid, mode, note, err := w.install(dir, base, []byte(text))
	if err != nil {
		return err
	}
	w.report(a, uid, gid, mode, note)
	return nil
}

func (w *configInit) errExists() error {
	return usageError("%s already exists: edit it with sudo mooring config edit", w.path)
}

// --- questions ------------------------------------------------------------------------------

// say writes to the terminal.
func (w *configInit) say(format string, a ...any) { fmt.Fprintf(w.tty, format, a...) }

// line asks one question on the terminal and returns the trimmed answer. The end of input (or a
// signal) ends the run: an unfinished line is not an answer.
func (w *configInit) line(prompt string) (string, error) {
	if w.wasInterrupted() {
		return "", w.errInitStopped()
	}
	fmt.Fprint(w.tty, prompt)
	s, err := w.in.ReadString('\n')
	if err != nil || w.wasInterrupted() {
		fmt.Fprintln(w.tty)
		return "", w.errInitStopped()
	}
	return strings.TrimSpace(s), nil
}

// secret asks for a value that is not echoed.
func (w *configInit) secret(prompt string) (string, error) {
	if w.wasInterrupted() {
		return "", w.errInitStopped()
	}
	s, err := w.readSecret(prompt)
	if err != nil || w.wasInterrupted() {
		return "", w.errInitStopped()
	}
	return s, nil
}

// ask asks every question and returns the answers. It creates nothing.
func (w *configInit) ask() (initAnswers, error) {
	a := initAnswers{EncryptionKey: w.newKey()}
	if ram, swap, ok := w.mem(); ok && ram+swap < initSmallHostBytes {
		a.SmallHost, a.MemMiB = true, (ram+swap)>>20
	}
	w.say("This writes %s: a new encryption key, the owner's sign-in and the edge's settings.\n", w.path)
	w.say("Nothing is written before the last answer. Ctrl-C stops without writing.\n\n")

	steps := []func(*initAnswers) error{w.askUsername, w.askPassword, w.askTOTP, w.askEmail, w.askDashboard, w.askBaseDomain}
	for _, step := range steps {
		if err := step(&a); err != nil {
			return initAnswers{}, err
		}
	}
	return a, nil
}

func (w *configInit) askUsername(a *initAnswers) error {
	for {
		s, err := w.line("Owner username [operator]: ")
		if err != nil {
			return err
		}
		if s == "" {
			s = "operator"
		}
		if err := validInitUsername(s); err != nil {
			w.say("  The username %v.\n", err)
			continue
		}
		a.Username = s
		return nil
	}
}

// validInitUsername is the config's rule for auth.username (it is required) and the terminal's:
// printable text of at most initMaxUsername bytes.
// Intentional: stricter than the config, which accepts any non-empty text. An arrow key pressed at
// the prompt types an escape sequence; a name holding one could not be typed at the login form.
func validInitUsername(s string) error {
	switch {
	case s == "":
		return errors.New("is needed")
	case len(s) > initMaxUsername:
		return fmt.Errorf("can be at most %d bytes long", initMaxUsername)
	case !printable(s):
		return errors.New("can hold only printable characters")
	}
	return nil
}

// printable reports that s is valid UTF-8 made of printable characters (the only space is ' ').
func printable(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

func (w *configInit) askPassword(a *initAnswers) error {
	for {
		pw, err := w.secret(fmt.Sprintf("Password (at least %d characters; it is not shown): ", minPasswordLen))
		if err != nil {
			return err
		}
		if len(pw) < minPasswordLen {
			w.say("  The password must be at least %d characters.\n", minPasswordLen)
			continue
		}
		again, err := w.secret("Confirm password: ")
		if err != nil {
			return err
		}
		if pw != again {
			w.say("  The passwords do not match.\n")
			continue
		}
		hash, err := w.hashPassword(pw)
		if err != nil {
			return fmt.Errorf("hash the password: %w; %s was not created", err, w.path)
		}
		a.PasswordHash = hash
		return nil
	}
}

func (w *configInit) askTOTP(a *initAnswers) error {
	for {
		s, err := w.line("Two-factor sign-in with an authenticator app? (Y/n): ")
		if err != nil {
			return err
		}
		switch strings.ToLower(s) {
		case "", "y", "yes":
		case "n", "no":
			w.say("  Two-factor sign-in is off. To add it later: mooring gen-totp, then sudo mooring config edit.\n")
			return nil
		default:
			continue
		}
		break
	}
	sec, err := w.newTOTP()
	if err != nil {
		return fmt.Errorf("make the TOTP secret: %w; %s was not created", err, w.path)
	}
	w.say("\nThe secret below is shown once, here. Anyone who sees it can make your codes: add it to the app now.\n")
	printTOTPEnrollment(w.tty, totpURL(initTOTPIssuer, a.Username, sec))
	w.say("\n")
	failed := false
	for {
		prompt := "Code from the app (6 digits): "
		if failed {
			prompt = `Code from the app (6 digits), or "skip" to go on without two-factor sign-in: `
		}
		s, err := w.line(prompt)
		if err != nil {
			return err
		}
		// Intentional: skipping is possible only after a code failed, and only by typing the word.
		if failed && strings.EqualFold(s, "skip") {
			w.say("  Two-factor sign-in is off: remove the entry from the app. To add it later: mooring gen-totp, then sudo mooring config edit.\n")
			return nil
		}
		if crypto.ValidateTOTP(sec, strings.ReplaceAll(s, " ", ""), w.now(), 1) {
			w.say("  Code accepted.\n")
			a.TOTPSecret = sec
			return nil
		}
		failed = true
		w.say("  That code is not valid. Enter the code the app shows now; codes depend on the time, so check the phone's and this server's clock.\n")
	}
}

func (w *configInit) askEmail(a *initAnswers) error {
	for {
		s, err := w.line("Email address for the certificate authority's account (Let's Encrypt): ")
		if err != nil {
			return err
		}
		if !looksLikeEmail(s) {
			w.say("  An email address is needed (name@example.com).\n")
			continue
		}
		c := *a
		c.ACMEEmail = s
		if !w.accepted(c) {
			continue
		}
		a.ACMEEmail = s
		return nil
	}
}

// looksLikeEmail is a shape check: printable, no space, one @ with text before it and a dotted
// name after it. The config itself only requires edge.acme_email to be set.
func looksLikeEmail(s string) bool {
	local, domain, ok := strings.Cut(s, "@")
	if !ok || local == "" || len(s) > 254 || !printable(s) || strings.ContainsAny(s, " <>,;") || strings.Contains(domain, "@") {
		return false
	}
	i := strings.LastIndex(domain, ".")
	return i > 0 && i < len(domain)-1
}

func (w *configInit) askDashboard(a *initAnswers) error {
	w.say("\nHow the dashboard is opened:\n")
	w.say("  1  through an SSH tunnel; it is not reachable from the internet\n")
	w.say("  2  at its own hostname over HTTPS, from the IP addresses you list (the SSH tunnel works too)\n")
	for {
		s, err := w.line("Choice [1]: ")
		if err != nil {
			return err
		}
		if s == "" || s == "1" {
			return nil
		}
		if s == "2" {
			break
		}
	}
	for {
		s, err := w.line("Dashboard hostname, for example mooring.example.com (blank: use the SSH tunnel only): ")
		if err != nil {
			return err
		}
		if s == "" {
			return nil
		}
		c := *a
		c.AdminHostname = strings.ToLower(s)
		if !w.accepted(c) {
			continue
		}
		a.AdminHostname = c.AdminHostname
		break
	}
	if a.TOTPSecret == "" {
		w.say("  Two-factor sign-in is off: at this hostname the login is protected by the password and the address list only.\n")
	}
	detected := w.detectIP()
	prompt := "IP addresses or CIDRs allowed to open the dashboard, separated by commas: "
	if detected != "" {
		w.say("  This session comes from %s.\n", detected)
		prompt = fmt.Sprintf("IP addresses or CIDRs allowed to open the dashboard, separated by commas [%s]: ", detected)
	}
	for {
		s, err := w.line(prompt)
		if err != nil {
			return err
		}
		if s == "" {
			s = detected
		}
		entries := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
		if len(entries) == 0 {
			w.say("  At least one address is needed: only the addresses listed can open the hostname.\n")
			continue
		}
		c := *a
		c.Allow = entries
		if !w.accepted(c) {
			continue
		}
		a.Allow = entries
		return nil
	}
}

func (w *configInit) askBaseDomain(a *initAnswers) error {
	for {
		s, err := w.line("Base domain for the apps' subdomains, for example apps.example.com (blank: none): ")
		if err != nil {
			return err
		}
		if s == "" {
			return nil
		}
		c := *a
		c.BaseDomain = strings.ToLower(s)
		if !w.accepted(c) {
			continue
		}
		a.BaseDomain = c.BaseDomain
		return nil
	}
}

// accepted reports that the config's own validation accepts the answers so far; when it doesn't,
// it prints why (the validation's messages, which show no value) so the question is asked again.
// One rule set: an answer is refused here exactly when serve would refuse the file.
func (w *configInit) accepted(a initAnswers) bool {
	if a.ACMEEmail == "" {
		a.ACMEEmail = "placeholder@example.com"
	}
	var msgs []string
	text, err := renderInitConfig(a)
	if err == nil {
		_, err = config.ParseNamed([]byte(text), "config.yaml")
	}
	if err == nil {
		return true
	}
	var d *yamldiag.Diagnostics
	if errors.As(err, &d) {
		for _, p := range d.Problems {
			msgs = append(msgs, p.Msg)
		}
	}
	if len(msgs) == 0 {
		msgs = []string{"that answer can't be written to the file"}
	}
	for _, m := range msgs {
		w.say("  %s\n", m)
	}
	return false
}

// --- the file -------------------------------------------------------------------------------

// yamlScalar is s as a YAML scalar on one line, written by the YAML encoder: double-quoted with
// every special character escaped (text that is not UTF-8 becomes a !!binary scalar).
func yamlScalar(s string) (string, error) {
	b, err := yaml.Marshal(&yaml.Node{Kind: yaml.ScalarNode, Style: yaml.DoubleQuotedStyle, Value: s})
	if err != nil {
		return "", err
	}
	out := strings.TrimSuffix(string(b), "\n")
	// The encoder writes a double-quoted scalar on one line; were that ever not so, nothing is
	// rendered.
	if out == "" || strings.ContainsAny(out, "\n\r") || !strings.HasSuffix(out, `"`) {
		return "", errors.New("a value can't be written on one line")
	}
	return out, nil
}

// renderInitConfig is the config file for the answers. Comments are fixed text: no answer is ever
// written outside a scalar the YAML encoder produced. Keys whose default is right are left out.
func renderInitConfig(a initAnswers) (string, error) {
	var (
		b    strings.Builder
		rerr error
	)
	q := func(s string) string {
		out, err := yamlScalar(s)
		if err != nil && rerr == nil {
			rerr = err
		}
		return out
	}
	p := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }

	p("%s\n", initSchemaLine)
	p("# Mooring host configuration, written by `mooring config init`.\n")
	p("# Change it with `sudo mooring config edit`. Keys that are not here use their defaults;\n")
	p("# docs/host-file.md lists every key.\n\n")

	p("# Encrypts the secrets Mooring stores and its backups. Keep a copy off this server:\n")
	p("# without the key they cannot be read.\n")
	p("encryption_key: %s\n\n", q(a.EncryptionKey))

	p("# Addresses that may reach the dashboard. The SSH tunnel arrives from the two loopback\n")
	p("# entries: keep them.\n")
	p("ip_allowlist:\n")
	for _, e := range slices.Concat(initLoopback, a.Allow) {
		p("  - %s\n", q(e))
	}
	p("\n")

	p("# The owner's sign-in. password_hash comes from `mooring hash-password`, totp_secret\n")
	p("# (two-factor sign-in) from `mooring gen-totp`.\n")
	p("auth:\n")
	p("  username: %s\n", q(a.Username))
	p("  password_hash: %s\n", q(a.PasswordHash))
	if a.TOTPSecret != "" {
		p("  totp_secret: %s\n", q(a.TOTPSecret))
	}
	p("\n")

	p("# The edge serves the apps over HTTPS. acme_email is the contact of the certificate\n")
	p("# authority's account; acme_ca is the authority (Let's Encrypt).\n")
	if a.BaseDomain != "" {
		p("# base_domain is the domain app subdomains are created under.\n")
	}
	p("edge:\n")
	p("  acme_email: %s\n", q(a.ACMEEmail))
	p("  acme_ca: %s\n", q(initACMECA))
	if a.BaseDomain != "" {
		p("  base_domain: %s\n", q(a.BaseDomain))
	}

	if a.AdminHostname != "" {
		p("\n# The dashboard's hostname, served over HTTPS to the addresses in ip_allowlist.\n")
		p("admin:\n")
		p("  hostname: %s\n", q(a.AdminHostname))
	}

	if a.SmallHost {
		p("\n# This server had %d MiB of RAM and swap together when the file was written.\n", a.MemMiB)
		p("server:\n")
		p("  # A deploy builds its services one at a time.\n")
		p("  build_concurrency: serial\n")
		p("  # The vulnerability scans run on this server. Uncomment a line to turn that scan off.\n")
		p("  # image_scan_enabled: false\n")
		p("  # host_scan_enabled: false\n")
	}
	if rerr != nil {
		return "", rerr
	}
	return b.String(), nil
}

// checkInitConfig is the gate before the install: serve's parser accepts text, and what it read is
// exactly the answers (initMatches).
func checkInitConfig(text string, a initAnswers, path string) error {
	cfg, err := config.ParseNamed([]byte(text), path)
	if err != nil {
		return err
	}
	return initMatches(cfg, a)
}

// initMatches reports how cfg differs from the answers (nil: it holds exactly them, and nothing
// the wizard must never write: a scan turned off, a lowered write-plane floor, another user).
// Its messages name keys only.
func initMatches(cfg *config.Config, a initAnswers) error {
	buildConcurrency := ""
	if a.SmallHost {
		buildConcurrency = "serial"
	}
	for _, c := range []struct {
		key string
		ok  bool
	}{
		{"encryption_key", cfg.EncryptionKey == a.EncryptionKey && cfg.EncryptionKeyPrevious == ""},
		{"ip_allowlist", slices.Equal(cfg.IPAllowlist, slices.Concat(initLoopback, a.Allow))},
		{"auth.username", cfg.Auth.Username == a.Username},
		{"auth.password_hash", cfg.Auth.PasswordHash == a.PasswordHash},
		{"auth.totp_secret", cfg.Auth.TOTPSecret == a.TOTPSecret},
		{"users", len(cfg.ExtraUsers) == 0},
		{"edge.acme_email", cfg.Edge.ACMEEmail == a.ACMEEmail},
		{"edge.acme_ca", cfg.Edge.ACMECA == initACMECA},
		{"edge.base_domain", cfg.Edge.BaseDomain == a.BaseDomain},
		{"admin.hostname", cfg.Admin.Hostname == a.AdminHostname && cfg.Admin.Subdomain == ""},
		{"trust_proxy", !cfg.TrustProxy && len(cfg.TrustedProxies) == 0},
		{"server.build_concurrency", cfg.Server.BuildConcurrency == buildConcurrency},
		{"server.image_scan_enabled", cfg.Server.ImageScanEnabled == nil},
		{"server.host_scan_enabled", cfg.Server.HostScanEnabled == nil},
		{"server.version_check_enabled", cfg.Server.VersionCheckEnabled == nil},
		{"docker.write_plane_min_mb", cfg.Docker.WritePlaneMinMB == 0},
	} {
		if !c.ok {
			return fmt.Errorf("the generated file does not hold the answer for %s", c.key)
		}
	}
	return nil
}

// install puts the checked text at the path as a new file: root and the service's group, 0640.
// Nothing at the path is ever replaced.
func (w *configInit) install(dir, base string, content []byte) (uid, gid int, mode fs.FileMode, note string, err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	// A signal's handler said the file was not created (or is about to): that must stay true.
	if w.interrupted {
		return 0, 0, 0, "", w.errInitStopped()
	}
	uid = os.Geteuid()
	gid, mode, note = newConfigOwner(w.groupID, w.path)
	fail := func(what string, err error) (int, int, fs.FileMode, string, error) {
		return 0, 0, 0, "", fmt.Errorf("%s: %w; %s was not created", what, err, w.path)
	}
	name, f, err := newPrivateFile(dir, "."+base+".new-", "")
	if err != nil {
		return fail("write the new file", err)
	}
	w.temp = name
	if err := fillPrivateFile(f, content); err != nil {
		_ = f.Close() // best effort: the write already failed, and that is the error reported
		return fail("write the new file", err)
	}
	if err := sealConfigFile(f, uid, gid, mode, w.chown); err != nil {
		return fail("write the new file", err)
	}
	if w.hook != nil {
		w.hook("before-install")
	}
	// Intentional: link(2), not rename(2). rename replaces whatever is at the path; link fails
	// with EEXIST when anything is there (a file another tool wrote meanwhile, a symlink), and
	// creates the name atomically otherwise. The private name is removed afterwards; a run killed
	// in between leaves it for the next config edit or config init to remove.
	if err := os.Link(name, w.path); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return 0, 0, 0, "", fmt.Errorf("%s appeared while the questions were being answered; it was not overwritten, and what was answered here was not written. Edit it with sudo mooring config edit", w.path)
		}
		return fail("install the new file", err)
	}
	w.installed = true
	if os.Remove(name) == nil {
		w.temp = ""
	}
	if w.hook != nil {
		w.hook("after-install")
	}
	_ = w.syncDir(dir)
	return uid, gid, mode, note, nil
}

// report says what was written and what to do next. It prints no secret: the key stays in the
// file.
func (w *configInit) report(a initAnswers, uid, gid int, mode fs.FileMode, note string) {
	p := func(format string, args ...any) { fmt.Fprintf(w.out, format, args...) }
	p("%s created (uid %d, gid %d, mode %#o)\n", w.path, uid, gid, mode)
	if note != "" {
		p("%s\n", note)
	}
	printServeRefusal(w.out, w.path, w.serveRefusal, "To fix its owner and mode:")

	p("\nBack up the encryption key now: the encryption_key line of %s (readable by root).\n", w.path)
	p("Keep a copy off this server. Without it the secrets Mooring stores and its backups cannot be read.\n")
	p("It is not printed here.\n")

	if a.SmallHost {
		p("\nThis server has %d MiB of RAM and swap together. The file sets server.build_concurrency: serial\n", a.MemMiB)
		p("and lists the switches of the two vulnerability scans as comments; no scan is turned off.\n")
		if ram, swap, ok := w.mem(); ok {
			if armed, _ := dockerexec.WritePlaneGate(ram, swap, 0); !armed {
				p("Below 900 MiB of RAM and swap deploys are disabled: add swap before starting the service.\n")
			}
		}
		p("These commands add a 2 GiB swap file. They are not run for you:\n")
		p("  sudo fallocate -l 2G /swapfile\n")
		p("  sudo chmod 600 /swapfile\n")
		p("  sudo mkswap /swapfile\n")
		p("  sudo swapon /swapfile\n")
		p("  echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab\n")
	}

	p("\nNext:\n")
	p("  sudo mooring doctor\n")
	p("  sudo systemctl enable --now mooring\n")
	if a.AdminHostname != "" {
		p("\nThe dashboard: point the DNS record of %s at this server, then open\n", a.AdminHostname)
		p("  https://%s\n", a.AdminHostname)
		p("from an address in ip_allowlist. The SSH tunnel works from anywhere; on your own computer:\n")
	} else {
		p("\nThe dashboard: on your own computer run\n")
	}
	p("  ssh -L 9000:127.0.0.1:9000 <you>@<server>\n")
	p("then open http://127.0.0.1:9000 and sign in with the username and password you chose.\n")
}

// --- stopping -------------------------------------------------------------------------------

// cleanup removes the file being installed and releases the lock. Safe to call more than once and
// from the signal handler; it waits for an install in progress.
func (w *configInit) cleanup() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.cleanupLocked()
}

func (w *configInit) cleanupLocked() {
	if w.temp != "" {
		_ = os.Remove(w.temp)
		w.temp = ""
	}
	if w.lock != nil {
		_ = w.lock.Close() // closing the descriptor releases the flock
		w.lock = nil
	}
}

// interrupt is what a signal does: from here on nothing is installed, the terminal is put back
// (a password prompt had turned the echo off), the lock is released, and the process ends with
// status 1. A signal that arrives after the install changes nothing: the run prints what to do
// next and ends by itself.
func (w *configInit) interrupt() {
	// Under the lock an install holds: either it finished (installed) or it will refuse.
	w.mu.Lock()
	w.interrupted = true
	installed, restore := w.installed, w.restoreTerm
	if installed {
		w.handled = true
		w.mu.Unlock()
		return
	}
	w.cleanupLocked()
	errOut := w.errOut
	w.mu.Unlock()
	if restore != nil {
		restore()
	}
	if errOut == nil {
		errOut = os.Stderr
	}
	fmt.Fprintf(errOut, "\nmooring config: interrupted; %s was not created\n", w.path)
	w.mu.Lock()
	w.handled = true
	w.mu.Unlock()
	w.exit(1)
}

// watchSignals makes SIGINT, SIGTERM, SIGHUP and SIGQUIT stop the run (interrupt). The returned
// func stops watching.
func (w *configInit) watchSignals() (stop func()) {
	sig := make(chan os.Signal, 1)
	done := make(chan struct{})
	// Intentional: SIGQUIT too. Go's default for it is a stack dump and an exit that would leave
	// the terminal without echo.
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	go func() {
		select {
		case <-done:
		case <-sig:
			w.interrupt()
		}
	}()
	return func() { signal.Stop(sig); close(done) }
}

// --- the address this session comes from ------------------------------------------------------

// detectClientIP is the address the operator's session comes from, proposed for ip_allowlist and
// confirmed by the operator ("": unknown). sshd sets SSH_CONNECTION and SSH_CLIENT; sudo usually
// drops them, so the login record of this terminal (`who -m`) is read next, then the records of
// the user who ran sudo when they all name one address. Only a plain IP address is ever returned.
func detectClientIP(getenv func(string) string, who func(args ...string) string) string {
	for _, v := range []string{"SSH_CONNECTION", "SSH_CLIENT"} {
		if f := strings.Fields(getenv(v)); len(f) > 0 {
			if ip, ok := remoteIP(f[0]); ok {
				return ip
			}
		}
	}
	if hosts := whoHosts(who("-m"), ""); len(hosts) == 1 {
		if ip, ok := remoteIP(hosts[0]); ok {
			return ip
		}
	}
	if user := getenv("SUDO_USER"); user != "" {
		found := ""
		for _, h := range whoHosts(who(), user) {
			ip, ok := remoteIP(h)
			if !ok || (found != "" && ip != found) {
				return ""
			}
			found = ip
		}
		return found
	}
	return ""
}

// whoHosts are the remote hosts of the lines of `who` output, "user tty date time (host)"; with a
// user, of that user's lines only. A line without a host (a console) counts as "".
func whoHosts(out, user string) []string {
	var hosts []string
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 || (user != "" && f[0] != user) {
			continue
		}
		last := f[len(f)-1]
		host := ""
		if strings.HasPrefix(last, "(") && strings.HasSuffix(last, ")") {
			host = last[1 : len(last)-1]
		}
		hosts = append(hosts, host)
	}
	return hosts
}

// remoteIP is s as a plain address a client can come from: no zone, not loopback, not unspecified.
func remoteIP(s string) (string, bool) {
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.Zone() != "" {
		return "", false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsUnspecified() {
		return "", false
	}
	return addr.String(), true
}

// runWho is the output of who(1) with args ("" when it can't be run). It only reads the login
// records.
func runWho(args ...string) string {
	// Intentional: fixed locations, not $PATH; this runs as root.
	for _, bin := range []string{"/usr/bin/who", "/bin/who"} {
		if _, err := os.Stat(bin); err != nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		// #nosec G204 -- bin is one of the fixed paths above; args are detectClientIP's constants
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Stdin = os.Stdin // who -m asks which terminal stdin is
		cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin"}
		out, err := cmd.Output()
		if err != nil || len(out) > 64<<10 {
			return ""
		}
		return string(out)
	}
	return ""
}
