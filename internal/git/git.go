package git

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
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
	// #nosec G204 -- r.binary is "git" (Open) and no shell runs. args are static flags, shas and refs
	// Mooring resolved itself (a rollback's commit is checked to be a full sha), repo paths after "--" or
	// behind "<sha>:", and a repo URL that ValidateRepoURL accepted.
	cmd := exec.CommandContext(ctx, r.binary, append(r.hardenedFlags(), args...)...)
	cmd.Env = r.baseEnv(env...)
	var out, errb cappedBuffer
	out.cap = maxOutputBytes
	errb.cap = 64 << 10
	cmd.Stdout = &out
	cmd.Stderr = &errb
	err = cmd.Run()
	return out.b.Bytes(), errb.b.Bytes(), err
}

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
	out, errb, err := r.run(ctx, nil, "ls-tree", "--full-tree", "-z", sha, "--", path)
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

// LsFiles returns up to a cap of regular-file paths in the commit (for the
// compose-path wizard; never a filesystem walk).
func (r *Repo) LsFiles(ctx context.Context, sha string) ([]string, error) {
	out, errb, err := r.run(ctx, nil, "ls-tree", "-r", "--full-tree", "--name-only", "-z", sha)
	if err != nil {
		return nil, classifyErr(errb, err)
	}
	names := splitNUL(out)
	if len(names) > 5000 {
		names = names[:5000]
	}
	return names, nil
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

// cappedBuffer is an io.Writer that stops accepting bytes past cap.
type cappedBuffer struct {
	b   bytes.Buffer
	cap int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if c.b.Len() >= c.cap {
		return len(p), nil // discard overflow, report success so the child isn't killed mid-write
	}
	room := c.cap - c.b.Len()
	if len(p) > room {
		c.b.Write(p[:room])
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
	msg string
	raw string
}

func (e *gitError) Error() string { return e.msg }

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
	s := strings.ToLower(string(stderr))
	var msg string
	switch {
	case isStaleLockStderr(s):
		// An interrupted/killed git op (reboot, OOM, cancellation) left a *.lock behind, wedging the
		// repo. The fetch path self-heals this (clears the lock + retries); if it still surfaces, the
		// operator knows it's a local lock, NOT a repo/credential problem.
		msg = "git: a previous git operation was interrupted and left a stale lock in the local clone (Mooring clears it and retries automatically)"
	case strings.Contains(s, "authentication") || strings.Contains(s, "403") || strings.Contains(s, "permission denied") || strings.Contains(s, "could not read") && strings.Contains(s, "credential"):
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
	return &gitError{msg: msg, raw: boundRawStderr(stderr)}
}

// isStaleLockStderr reports whether git's (already-lowercased) stderr is the "another git process /
// *.lock: File exists" error a crashed/interrupted git op leaves behind.
func isStaleLockStderr(s string) bool {
	return strings.Contains(s, "another git process seems to be running") ||
		(strings.Contains(s, ".lock") && strings.Contains(s, "file exists")) ||
		(strings.Contains(s, "unable to create") && strings.Contains(s, ".lock"))
}

// StaleLock reports whether a classified git error is the stale-lock error (used by the fetch
// self-heal to decide whether to clear the lock and retry).
func StaleLock(err error) bool {
	var ge *gitError
	if errors.As(err, &ge) {
		return isStaleLockStderr(strings.ToLower(ge.raw))
	}
	return false
}

func itoa(n int) string { return strconv.Itoa(n) }
