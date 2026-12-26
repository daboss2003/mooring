package git

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Ref names. The object store is per-app, so a single staged/deployed ref each.
const (
	StagedRef   = "refs/mooring/staged"
	DeployedRef = "refs/mooring/deployed"
)

const (
	maxCatFileBytes = 1 << 20 // a single config/compose file
	maxOutputBytes  = 8 << 20 // any git command's stdout
)

// Repo is a per-app bare object store with hardened git access.
type Repo struct {
	dir    string
	binary string // "git"; overridable in tests
}

// Open opens (creating a bare repo if needed) the per-app object store at dir, and makes sure its
// info/attributes neutralises the attributes that change what `git archive` writes (archiveAttributes).
func Open(dir string) (*Repo, error) {
	r := &Repo{dir: dir, binary: "git"}
	if _, err := os.Stat(filepath.Join(dir, "HEAD")); err != nil {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		if _, _, e := r.run(context.Background(), nil, "init", "--bare", "--quiet"); e != nil {
			return nil, fmt.Errorf("git: init bare: %w", e)
		}
	}
	if err := writeArchiveAttributes(dir); err != nil {
		return nil, fmt.Errorf("git: info/attributes: %w", err)
	}
	return r, nil
}

// archiveAttributes is the object store's info/attributes. `git archive` reads the archived commit's own
// .gitattributes: `export-subst` makes it expand `$Format:…$` in a file (a 14-byte .env becomes the commit
// message), `export-ignore` leaves a file out (the run dir keeps the previous release's copy). Mooring reads
// files such as .env from the commit (CatFile) and checks them before the checkout writes the run dir from the
// archive, so both are unset for every path: info/attributes takes precedence over every .gitattributes in a
// commit. The other attributes a checkout applies too (text/eol, ident, working-tree-encoding, filter) are left
// as git applies them.
const archiveAttributes = "# Written by Mooring: the run dir gets each file of a commit as the commit holds it.\n* -export-subst -export-ignore\n"

// writeArchiveAttributes makes dir/info/attributes hold archiveAttributes: unchanged when it does, else replaced
// whole through a temporary file and a rename, so an archive running meanwhile never reads it half written.
func writeArchiveAttributes(dir string) error {
	info := filepath.Join(dir, "info")
	path := filepath.Join(info, "attributes")
	if b, err := os.ReadFile(path); err == nil && string(b) == archiveAttributes { // #nosec G304 -- path is info/attributes in the object store dir Mooring owns
		return nil
	}
	if err := os.MkdirAll(info, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(info, ".attributes-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, werr := f.WriteString(archiveAttributes)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Rename(tmp, path)
	}
	if werr != nil {
		_ = os.Remove(tmp)
	}
	return werr
}

// hardenedFlags are applied to EVERY invocation (plan §7.6 red-team): no hooks,
// no fsmonitor, no symlink materialization, no ext/file transports, no
// submodule recursion, no gc, no credential helpers, neutralized LFS filters.
func (r *Repo) hardenedFlags() []string {
	return []string{
		"--git-dir=" + r.dir,
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.fsmonitor=false",
		"-c", "core.symlinks=false",
		"-c", "protocol.ext.allow=never",
		"-c", "protocol.file.allow=never",
		"-c", "submodule.recurse=false",
		"-c", "gc.auto=0",
		"-c", "credential.helper=",
		"-c", "core.askPass=",
		"-c", "filter.lfs.smudge=cat",
		"-c", "filter.lfs.process=",
		"-c", "filter.lfs.required=false",
	}
}

func (r *Repo) baseEnv(extra ...string) []string {
	env := []string{
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"HOME=", // no ~/.gitconfig, no ~/.ssh
		"GIT_TERMINAL_PROMPT=0",
		"GIT_LFS_SKIP_SMUDGE=1",
		"GIT_ALLOW_PROTOCOL=https:ssh:git", // belt-and-suspenders transport allowlist
	}
	if p, ok := os.LookupEnv("PATH"); ok {
		env = append(env, "PATH="+p)
	}
	return append(env, extra...)
}

// run executes a hardened git command, capping stdout/stderr.
func (r *Repo) run(ctx context.Context, env []string, args ...string) (stdout, stderr []byte, err error) {
	stdout, stderr, _, err = r.runCut(ctx, env, args...)
	return stdout, stderr, err
}

// runCut is run, and cut says whether git wrote more than maxOutputBytes to stdout (stdout is then the first
// maxOutputBytes).
func (r *Repo) runCut(ctx context.Context, env []string, args ...string) (stdout, stderr []byte, cut bool, err error) {
	// #nosec G204 -- r.binary is "git" (Open) and no shell runs. args are static flags, shas and refs
	// Mooring resolved itself (a rollback's commit is checked to be a full sha), repo paths after "--" or
	// behind "<sha>:", and a repo URL that ValidateRepoURL accepted, after "--".
	cmd := exec.CommandContext(ctx, r.binary, append(r.hardenedFlags(), args...)...)
	cmd.Env = r.baseEnv(env...)
	inOwnGroup(cmd)
	cmd.WaitDelay = gitWaitDelay
	var out, errb cappedBuffer
	out.cap = maxOutputBytes
	errb.cap = 64 << 10
	cmd.Stdout = &out
	cmd.Stderr = &errb
	err = cmd.Run()
	if err != nil && ctx.Err() != nil {
		err = fmt.Errorf("%w (git: %v)", ctx.Err(), err) // the cancel, not git, ended it
	}
	return out.b.Bytes(), errb.b.Bytes(), out.cut, err
}

// gitWaitDelay bounds how long a git command's output pipes are waited for once git has exited
// or its context is done (exec.Cmd.WaitDelay).
// Intentional: 5 s, then the pipes are closed — a backstop to the process-group kill on cancel
// (inOwnGroup): a child of git's that left the group, or that git left running when it exited on
// its own, would otherwise hold git's stdout/stderr open to the end of its own timeouts (an 8 s
// fetch deadline returned after 75 s).
const gitWaitDelay = 5 * time.Second

// ResolveRef returns the commit sha a ref or sha points at (verified to exist).
func (r *Repo) ResolveRef(ctx context.Context, ref string) (string, error) {
	out, errb, err := r.run(ctx, nil, "rev-parse", "--verify", "--quiet", ref+"^{commit}")
	if err != nil {
		return "", classifyErr(errb, err)
	}
	sha := strings.TrimSpace(string(out))
	if !isFullSha(sha) {
		return "", errors.New("git: could not resolve ref to a commit")
	}
	return sha, nil
}

// CatFile reads a file's bytes from the pinned commit's tree — object-store only,
// no worktree, no smudge. It first rejects any symlink/gitlink on the path: a
// single ls-tree resolves the path THROUGH real trees, so a regular-blob result
// guarantees no symlink/gitlink component (git can't descend a blob).
func (r *Repo) CatFile(ctx context.Context, sha, path string) ([]byte, error) {
	if !isFullSha(sha) {
		return nil, errors.New("git: cat-file requires a full commit sha")
	}
	clean := cleanRepoPath(path)
	if clean == "" {
		return nil, errors.New("git: invalid path")
	}
	mode, _, err := r.treeEntry(ctx, sha, clean)
	if err != nil {
		return nil, err
	}
	if mode != "100644" && mode != "100755" {
		return nil, fmt.Errorf("git: %q is not a regular file (mode %s; symlinks/gitlinks rejected)", path, mode)
	}
	out, errb, err := r.run(ctx, nil, "cat-file", "blob", sha+":"+clean)
	if err != nil {
		return nil, classifyErr(errb, err)
	}
	if len(out) > maxCatFileBytes {
		return nil, errors.New("git: file exceeds size cap")
	}
	return out, nil
}

// treeEntry returns the (mode, objectSha) of the single tree entry at path under
// the commit, or an error if the path doesn't resolve to exactly one entry.
func (r *Repo) treeEntry(ctx context.Context, sha, path string) (mode, obj string, err error) {
	// --literal-pathspecs: path is a name; ":(top)x" would be the root's x to git, and cat-file reads ":(top)x".
	out, errb, err := r.run(ctx, nil, "--literal-pathspecs", "ls-tree", "--full-tree", "-z", sha, "--", path)
	if err != nil {
		return "", "", classifyErr(errb, err)
	}
	entries := splitNUL(out)
	if len(entries) != 1 {
		return "", "", fmt.Errorf("git: path %q not found in commit", path)
	}
	// format: "<mode> <type> <objectsha>\t<name>"
	line := entries[0]
	tab := strings.IndexByte(line, '\t')
	if tab < 0 {
		return "", "", errors.New("git: malformed ls-tree output")
	}
	fields := strings.Fields(line[:tab])
	if len(fields) < 3 {
		return "", "", errors.New("git: malformed ls-tree output")
	}
	return fields[0], fields[2], nil
}

// FileExists reports whether path is a regular file in the commit (no symlink).
func (r *Repo) FileExists(ctx context.Context, sha, path string) bool {
	mode, _, err := r.treeEntry(ctx, sha, cleanRepoPath(path))
	return err == nil && (mode == "100644" || mode == "100755")
}

// LsFilesCap is how many paths LsFiles and LsFilesIn return at most; LsFiles says nothing when it cuts the list.
const LsFilesCap = 5000

// LsFiles returns up to LsFilesCap regular-file paths in the commit (for the
// compose-path wizard; never a filesystem walk).
func (r *Repo) LsFiles(ctx context.Context, sha string) ([]string, error) {
	out, errb, err := r.run(ctx, nil, "ls-tree", "-r", "--full-tree", "--name-only", "-z", sha)
	if err != nil {
		return nil, classifyErr(errb, err)
	}
	names := splitNUL(out)
	if len(names) > LsFilesCap {
		names = names[:LsFilesCap]
	}
	return names, nil
}

// LsFilesIn lists the files of commit sha under dir, a folder named from the repository root ("" or "." is the
// whole tree), each named from the root as LsFiles names them, at most LsFilesCap. cut is true when git's list
// held more than it returns: more than LsFilesCap names, or stdout past maxOutputBytes (the last, maybe
// partial, name is then dropped).
func (r *Repo) LsFilesIn(ctx context.Context, sha, dir string) (names []string, cut bool, err error) {
	if !isFullSha(sha) {
		return nil, false, errors.New("git: ls-tree requires a full commit sha")
	}
	// --literal-pathspecs: dir is a name, never pathspec magic (":/x", ":(exclude)x") or a wildcard.
	args := []string{"--literal-pathspecs", "ls-tree", "-r", "--full-tree", "--name-only", "-z", sha}
	if dir != "" && dir != "." {
		if !cleanFolder(dir) {
			return nil, false, fmt.Errorf("git: %q is not a folder of the repository", dir)
		}
		// With the "/", a file named dir is not listed: ls-tree takes "dir" as a file or a folder.
		args = append(args, "--", dir+"/")
	}
	out, errb, over, err := r.runCut(ctx, nil, args...)
	if err != nil {
		if cerr := ctx.Err(); cerr != nil {
			return nil, false, fmt.Errorf("git: list files: %w", cerr)
		}
		return nil, false, classifyErr(errb, err)
	}
	names = splitNUL(out)
	if over && len(names) > 0 {
		names = names[:len(names)-1]
	}
	if len(names) > LsFilesCap {
		names, over = names[:LsFilesCap], true
	}
	return names, over, nil
}

// cleanFolder reports whether dir is a folder name git prints: relative, no "", "." or ".." segment, no NUL.
func cleanFolder(dir string) bool {
	return dir != "" && !strings.HasPrefix(dir, "/") && !strings.ContainsRune(dir, 0) && path.Clean(dir) == dir &&
		dir != ".." && !strings.HasPrefix(dir, "../")
}

// LsTreeRoot lists the names directly under the commit's ROOT tree (NOT recursive),
// so callers that only care about top-level files (e.g. the mooring*.yaml discovery)
// never depend on a capped full-tree walk that could drop a root entry behind 5000
// nested files. Bounded by the number of root entries (and the shared output cap).
func (r *Repo) LsTreeRoot(ctx context.Context, sha string) ([]string, error) {
	out, errb, err := r.run(ctx, nil, "ls-tree", "--full-tree", "--name-only", "-z", sha)
	if err != nil {
		return nil, classifyErr(errb, err)
	}
	return splitNUL(out), nil
}

// SetDeployedRef pins the deployed commit so gc can never prune it (rollback
// stays valid).
func (r *Repo) SetDeployedRef(ctx context.Context, sha string) error {
	_, errb, err := r.run(ctx, nil, "update-ref", DeployedRef, sha)
	if err != nil {
		return classifyErr(errb, err)
	}
	return nil
}

// RefSha returns the sha a local mooring ref points at, or "" if unset.
func (r *Repo) RefSha(ctx context.Context, ref string) string {
	out, _, err := r.run(ctx, nil, "rev-parse", "--verify", "--quiet", ref)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func isFullSha(s string) bool {
	if len(s) != 40 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// cleanRepoPath normalizes a repo-relative path and rejects traversal/absolute.
func cleanRepoPath(p string) string {
	p = strings.TrimSpace(p)
	p = strings.TrimPrefix(p, "./")
	if p == "" || strings.HasPrefix(p, "/") {
		return ""
	}
	clean := filepath.ToSlash(filepath.Clean(p))
	if clean == ".." || strings.HasPrefix(clean, "../") {
		return ""
	}
	return clean
}

func splitNUL(b []byte) []string {
	var out []string
	for _, p := range strings.Split(string(b), "\x00") {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// cappedBuffer is an io.Writer that stops accepting bytes past cap; cut says it discarded some.
type cappedBuffer struct {
	b   bytes.Buffer
	cap int
	cut bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if c.b.Len() >= c.cap {
		c.cut = true
		return len(p), nil // discard overflow, report success so the child isn't killed mid-write
	}
	room := c.cap - c.b.Len()
	if len(p) > room {
		c.b.Write(p[:room])
		c.cut = true
		return len(p), nil
	}
	return c.b.Write(p)
}

// gitError carries the operator-safe CLASSIFIED message (what Error / last_fetch_error / the audit
// log see — plan §7.6: classified, not echoed) PLUS a bounded snippet of the RAW git stderr for
// operator-only journald diagnostics (RawStderr). The raw snippet is credential-free by construction
// — Mooring never puts a credential in the git argv/URL (SSH uses a key FILE; HTTPS uses GIT_ASKPASS)
// — and boundRawStderr redacts any userinfo as belt-and-suspenders. The raw snippet is NEVER surfaced
// in the UI or audit; only a deliberate operator-log call (git.RawStderr) can read it.
type gitError struct {
	msg   string
	raw   string
	cause error // the context's error, for a fetch that timed out or was cancelled
	stale bool  // classified as a stale lock, from the whole of git's stderr (raw is cut)
}

func (e *gitError) Error() string { return e.msg }
func (e *gitError) Unwrap() error { return e.cause }

// RawStderr returns the bounded, redacted raw git stderr behind a classified git error (for OPERATOR
// journald logs only — it makes an opaque "repository or ref not found" show the actual git message),
// or "" if err isn't a classified git error.
func RawStderr(err error) string {
	var ge *gitError
	if errors.As(err, &ge) {
		return ge.raw
	}
	return ""
}

var urlUserinfoRe = regexp.MustCompile(`(https?://)[^/@\s]*@`)

func boundRawStderr(stderr []byte) string {
	s := strings.TrimSpace(string(stderr))
	s = urlUserinfoRe.ReplaceAllString(s, "$1") // defense-in-depth: strip any user:pass@ (never present)
	if len(s) > 600 {
		s = s[:600] + "…"
	}
	return s
}

// classifyErr categorizes a git failure so a credential in a URL can never surface in
// last_fetch_error/audit (plan §7.6: classified, not echoed). The returned error ALSO carries the
// raw (bounded, redacted) stderr for operator journald diagnostics via git.RawStderr.
func classifyErr(stderr []byte, err error) error {
	return classify(stderr, isStaleLockStderr(strings.ToLower(string(stderr))))
}

// classify is classifyErr on text, except that stale (git's own stderr is the stale-lock error)
// is decided by the caller: fetchError adds ssh's log to text but decides stale without it.
func classify(text []byte, stale bool) error {
	s := strings.ToLower(string(text))
	var msg string
	switch {
	case stale:
		// An interrupted/killed git op (reboot, OOM, cancellation) left a *.lock behind, wedging the
		// repo. The fetch path self-heals this (clears the lock + retries); if it still surfaces, the
		// operator knows it's a local lock, NOT a repo/credential problem.
		msg = "git: a previous git operation was interrupted and left a stale lock in the local clone (Mooring clears it and retries automatically)"
	case sshConnectFailed(s):
		// Before the checks below: some of ssh's reasons ("no route to host") match none of them.
		msg = "git: network error reaching the remote"
	case strings.Contains(s, "authentication") || isHTTP403(s) || strings.Contains(s, "permission denied") || strings.Contains(s, "could not read") && strings.Contains(s, "credential"):
		msg = "git: authentication failed"
	case strings.Contains(s, "host key") || strings.Contains(s, "known_hosts") || strings.Contains(s, "host key verification"):
		msg = "git: host key verification failed"
	case strings.Contains(s, "could not resolve host") || strings.Contains(s, "connection") || strings.Contains(s, "timed out") || strings.Contains(s, "network"):
		msg = "git: network error reaching the remote"
	case strings.Contains(s, "not found") || strings.Contains(s, "does not exist") || strings.Contains(s, "not a git repository"):
		// GitHub answers "Repository not found" for BOTH a missing/renamed repo AND a token/key that
		// lost access (it hides private repos), so spell out both so the operator knows where to look.
		// NOTE: matched on the specific phrases, NOT a loose "repository"+"not" — that used to
		// mis-bucket a stale-lock error ("...another... in this repository...") as not-found.
		msg = "git: repository or ref not found — check the repo URL (renamed/moved?) and that the access token or deploy key is still valid and authorized for it"
	default:
		msg = "git: command failed"
	}
	return &gitError{msg: msg, raw: boundRawStderr(text), stale: stale}
}

// isHTTP403 reports whether git's (lower-case) stderr holds an HTTP 403 in curl's or git's own
// wording: "the requested url returned error: 403" (older curl adds " forbidden") on any request,
// "rpc failed; http 403" on the pack request. A bare "403" is no answer from an HTTP server:
// ssh's lines name addresses and ports ("connection closed by 2001:db8:403::7 port 22").
func isHTTP403(s string) bool {
	return strings.Contains(s, "returned error: 403") || strings.Contains(s, "rpc failed; http 403")
}

// fetchError classifies a failed fetch from git's stderr and ssh's own messages (sshLog, what ssh
// wrote to its -E file; nil over https), in that order: the operator log is cut at 600 characters
// and git's lines come first. Whether it is a stale lock (the message, and StaleLock's answer) is
// decided from git's stderr alone: ssh logs a server's disconnect message verbatim, line breaks
// included, so its log can hold any line the server chose.
// Intentional: git's stderr still carries what the server prints (its "remote: " lines, and over
// ssh its own stderr, unprefixed), so a server can still make a fetch read as a stale lock. That
// costs one clear-and-retry of the local locks under the caller's single-flight gate, as a real
// stale lock does.
// A fetch whose context ended says so, wrapping the context's error, whatever git printed as it
// was killed.
func fetchError(ctx context.Context, sshLog, stderr []byte, err error) error {
	stale := isStaleLockStderr(strings.ToLower(string(stderr)))
	text := stderr
	if len(sshLog) > 0 {
		own := bytes.ReplaceAll(sshLog, []byte("\r"), nil)
		text = append(append(append([]byte{}, stderr...), '\n'), own...)
	}
	switch cerr := ctx.Err(); {
	case errors.Is(cerr, context.DeadlineExceeded):
		return &gitError{msg: "git: fetch timed out", raw: boundRawStderr(text), cause: cerr}
	case cerr != nil:
		return &gitError{msg: "git: fetch cancelled", raw: boundRawStderr(text), cause: cerr}
	}
	return classify(text, stale)
}

// isStaleLockStderr reports whether git's (already-lowercased) stderr is the "another git process /
// *.lock: File exists" error a crashed/interrupted git op leaves behind.
func isStaleLockStderr(s string) bool {
	return strings.Contains(s, "another git process seems to be running") ||
		(strings.Contains(s, ".lock") && strings.Contains(s, "file exists")) ||
		(strings.Contains(s, "unable to create") && strings.Contains(s, ".lock"))
}

// StaleLock reports whether a classified git error is the stale-lock error (used by the fetch
// self-heal to decide whether to clear the lock and retry). It is the classification's own
// answer, from the whole of git's stderr (never ssh's log), so it agrees with the message however
// long the output was; a fetch whose context ended is never one.
func StaleLock(err error) bool {
	var ge *gitError
	return errors.As(err, &ge) && ge.stale
}

func itoa(n int) string { return strconv.Itoa(n) }
