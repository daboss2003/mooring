package git

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/daboss2003/mooring/internal/safefs"
)

// Creds carries fetch credentials. They are written to a 0700 PrivateTmp dir and
// passed to git via an askpass helper / GIT_SSH_COMMAND — NEVER in the URL argv.
type Creds struct {
	Token      string // https PAT (username defaults to x-access-token)
	SSHKey     string // ssh private key (PEM)
	KnownHosts string // pinned known_hosts for ssh (required for ssh)
}

// Fetch fetches the fully-qualified ref into the staged ref and returns its sha.
// It performs NO worktree change and runs nothing live (read-plane).
func (r *Repo) Fetch(ctx context.Context, repoURL, ref string, creds Creds) (string, error) {
	if err := ValidateRepoURL(repoURL); err != nil {
		return "", err
	}
	repoURL = strings.TrimSpace(repoURL) // git gets the URL ValidateRepoURL checked
	if ref == "" {
		return "", errors.New("git: a fully-qualified ref is required (e.g. refs/heads/main)")
	}
	// The host is resolved and checked here, before every fetch, and git is pinned to the
	// checked addresses: https through curl's resolve list, which holds them all; ssh through
	// HostName, one address per attempt, moving on only when ssh could not connect.
	// Intentional: two paths are still resolved by git/curl itself, unchecked — the target of
	// an https redirect (git's http.followRedirects default is kept: an owner decision) and
	// any https fetch on git < 2.37 (Ubuntu 22.04 ships 2.34), which ignores http.curloptResolve
	// as it ignores any setting it doesn't know.
	rm, err := checkRemote(ctx, repoURL)
	if err != nil {
		return "", err
	}
	credDir, err := os.MkdirTemp("", "hm-git-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(credDir)
	if err := os.Chmod(credDir, 0o700); err != nil { // #nosec G302 -- a directory: 0700 is owner-only (x is needed to enter it)
		return "", err
	}
	var pin []string
	if rm.scheme == "https" && rm.named {
		pin = []string{"-c", "http.curloptResolve=" + curlResolveEntry(rm)}
	}
	attempts := 1 // curl walks the resolve list itself
	sshLog := ""
	if rm.scheme == "ssh" {
		attempts = min(len(rm.addrs), maxSSHAttempts)
		sshLog = filepath.Join(credDir, sshLogName)
	}

	refspec := "+" + ref + ":" + StagedRef
	var sha string
	for i := 0; i < attempts; i++ {
		rm.addr = rm.addrs[i]
		env, cerr := credEnv(credDir, creds, rm) // rewrites the same credential files each attempt
		if cerr != nil {
			return "", cerr
		}
		sha, err = r.fetchOnce(ctx, env, pin, repoURL, refspec, sshLog)
		if err != nil && StaleLock(err) {
			// A crashed/killed/cancelled/rebooted fetch leaves a *.lock (e.g. shallow.lock) behind and
			// wedges the clone FOREVER — every later fetch fails "File exists". Git ops on this repo are
			// single-flighted by the caller (the gitDeploy semaphore), so a lock present now means a
			// PREVIOUS op died with no live holder — safe to clear and retry ONCE (self-heal, mirroring
			// the container-name-conflict recovery).
			r.clearStaleLocks()
			sha, err = r.fetchOnce(ctx, env, pin, repoURL, refspec, sshLog)
		}
		// The host key, the credentials and the repo are the same at every address: only a
		// connection ssh could not open is worth another address.
		if err == nil || ctx.Err() != nil || sshLog == "" || !sshCouldNotConnect(readSSHLog(sshLog), rm.addr) {
			break
		}
	}
	return sha, err
}

// maxSSHAttempts caps how many of the checked addresses one ssh fetch tries.
const maxSSHAttempts = 4

// sshLogName is the file in the credential dir that ssh writes its own messages to (-E), apart
// from git's stderr, which carries the server's lines without a "remote: " prefix.
const sshLogName = "ssh.log"

// maxSSHLog bounds how much of ssh's log a fetch reads: the end of it.
const maxSSHLog = 64 << 10

// readSSHLog returns the last maxSSHLog bytes of the ssh log at path; nil when path is "" or
// ssh wrote none.
func readSSHLog(path string) []byte {
	if path == "" {
		return nil
	}
	f, err := os.Open(path) // #nosec G304 -- ssh.log in the 0700 credential dir Fetch made
	if err != nil {
		return nil
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() > maxSSHLog {
		if _, err := f.Seek(st.Size()-maxSSHLog, io.SeekStart); err != nil {
			return nil
		}
	}
	b, _ := io.ReadAll(io.LimitReader(f, maxSSHLog))
	return b
}

// sshCouldNotConnect reports whether ssh's own log (its -E file) ends with ssh's "ssh: connect to
// host <addr> port …" line for this attempt's address, a connection that was never made (refused,
// timed out, no route, no usable address family); ssh exits right after writing it. Git's stderr
// is never read for this.
// Intentional: the last line only, and a server can still forge it — ssh logs some fields of the
// SSH protocol verbatim, line breaks included: a disconnect message (ssh writes a line of its own
// after it) and the algorithms of an offer it can't accept (it doesn't). That moves the fetch to the
// next checked address of the same name, which the server could as well get by refusing the
// connection.
func sshCouldNotConnect(log []byte, addr netip.Addr) bool {
	s := strings.TrimRight(strings.ToLower(string(log)), "\r\n\t ")
	last := strings.TrimSpace(s[strings.LastIndexByte(s, '\n')+1:])
	return strings.HasPrefix(last, "ssh: connect to host "+addr.String()+" port ") && connectFailReason(last)
}

// sshConnectFailed reports whether text holds an "ssh: connect to host …" line for a connection
// that was never made. It only picks the classified message (some of ssh's reasons, such as "no
// route to host", match no other check); sshCouldNotConnect alone decides whether another
// address is tried.
func sshConnectFailed(text string) bool {
	for _, l := range strings.Split(strings.ToLower(text), "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "ssh: connect to host ") && connectFailReason(l) {
			return true
		}
	}
	return false
}

// connectFailReason reports whether a lower-case ssh connect line gives a reason that means the
// connection was never made.
func connectFailReason(l string) bool {
	for _, why := range []string{"connection refused", "timed out", "no route to host", "network is unreachable",
		"host is unreachable", "host is down", "address family not supported", "cannot assign requested address"} {
		if strings.Contains(l, why) {
			return true
		}
	}
	return false
}

// fetchOnce runs a single shallow fetch of refspec into the staged ref. pin holds `-c`
// settings that must precede the subcommand; sshLog is the file ssh's -E option names ("" over
// https). "--" ends git's options, so git reads repoURL as the repository whatever it starts
// with (ValidateRepoURL refuses a leading "-" as well).
func (r *Repo) fetchOnce(ctx context.Context, env, pin []string, repoURL, refspec, sshLog string) (string, error) {
	if sshLog != "" {
		_ = os.Remove(sshLog) // ssh appends to it: each run reads only its own messages
	}
	args := append(append([]string{}, pin...),
		"fetch", "--no-tags", "--no-recurse-submodules", "--no-write-fetch-head",
		"--force", "--quiet", "--depth=1", "--", repoURL, refspec)
	_, errb, ferr := r.run(ctx, env, args...)
	if ferr != nil {
		return "", fetchError(ctx, readSSHLog(sshLog), errb, ferr)
	}
	sha, err := r.ResolveRef(ctx, StagedRef)
	if err != nil && ctx.Err() != nil {
		return "", fetchError(ctx, nil, []byte(RawStderr(err)), err)
	}
	return sha, err
}

// curlResolveEntry is the CURLOPT_RESOLVE entry pinning rm's host and port to its checked
// addresses, comma-separated in resolver order (an IPv6 address in brackets); curl 7.59 and
// later take the list and try the addresses in turn.
func curlResolveEntry(rm remote) string {
	list := make([]string, len(rm.addrs))
	for i, a := range rm.addrs {
		list[i] = a.String()
		if a.Is6() {
			list[i] = "[" + list[i] + "]"
		}
	}
	return rm.host + ":" + rm.port + ":" + strings.Join(list, ",")
}

// clearStaleLocks removes the lock files a crashed git op can strand in the bare repo: the
// top-level *.lock (shallow.lock, index.lock, config.lock, packed-refs.lock, FETCH_HEAD.lock, …)
// plus the staged/deployed ref locks. Best-effort — a missing file is fine. Only ever called after
// a "lock exists" error under the caller's single-flight gate, so nothing live holds these.
func (r *Repo) clearStaleLocks() {
	if matches, err := filepath.Glob(filepath.Join(r.dir, "*.lock")); err == nil {
		for _, m := range matches {
			_ = os.Remove(m)
		}
	}
	_ = os.Remove(filepath.Join(r.dir, StagedRef+".lock"))
	_ = os.Remove(filepath.Join(r.dir, DeployedRef+".lock"))
}

// credEnv writes credential material into credDir (0600) and returns the git env
// extras that reference it (askpass helper for https, GIT_SSH_COMMAND for ssh). Every ssh
// remote gets GIT_SSH_COMMAND, key or not, so ssh connects to the checked address.
func credEnv(credDir string, creds Creds, rm remote) ([]string, error) {
	if rm.scheme == "ssh" {
		// -E: ssh writes its own messages to a file the server can't reach (sshCouldNotConnect).
		sshCmd := "ssh -E " + shJoin(filepath.Join(credDir, sshLogName))
		if creds.SSHKey != "" {
			keyPath := filepath.Join(credDir, "id")
			// Normalize line endings: a private key pasted into a browser <textarea> is submitted with
			// CRLF (per the HTML form spec), and OpenSSH rejects a key file containing '\r' as "invalid
			// format" — which surfaces as an opaque "authentication failed". Strip CR to LF.
			if err := os.WriteFile(keyPath, []byte(ensureTrailingNL(stripCR(creds.SSHKey))), 0o600); err != nil {
				return nil, err
			}
			khPath := filepath.Join(credDir, "known_hosts")
			if err := os.WriteFile(khPath, []byte(stripCR(creds.KnownHosts)), 0o600); err != nil {
				return nil, err
			}
			// StrictHostKeyChecking=yes with a pinned known_hosts; empty known_hosts
			// fails closed. IdentitiesOnly so only our key is offered.
			sshCmd += fmt.Sprintf(" -i %s -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=%s -o BatchMode=yes",
				shJoin(keyPath), shJoin(khPath))
		} else {
			sshCmd += " -o BatchMode=yes"
		}
		return []string{"GIT_SSH_COMMAND=" + sshCmd + " " + sshPinOptions(rm)}, nil
	}
	if tok := strings.TrimSpace(creds.Token); tok != "" {
		tokPath := filepath.Join(credDir, "token")
		// TrimSpace: the askpass helper cat's this file as the password, so a trailing newline/CR
		// (e.g. a token pasted into a <textarea>) would be sent as part of the credential and rejected.
		if err := os.WriteFile(tokPath, []byte(tok), 0o600); err != nil {
			return nil, err
		}
		askPath := filepath.Join(credDir, "askpass")
		// Fixed-content helper: username -> x-access-token, password -> token file.
		script := "#!/bin/sh\ncase \"$1\" in *[Uu]sername*) printf 'x-access-token';; *) cat \"$MOORING_TOKEN_FILE\";; esac\n"
		if err := os.WriteFile(askPath, []byte(script), 0o700); err != nil { // #nosec G306 -- git runs the askpass helper, so it must be executable; owner-only, in the 0700 credDir
			return nil, err
		}
		return []string{"GIT_ASKPASS=" + askPath, "MOORING_TOKEN_FILE=" + tokPath}, nil
	}
	// Public repo (no creds) — fine for https public clones.
	return nil, nil
}

// sshPinOptions makes ssh connect to rm.addr, this attempt's checked address (HostName), while it still checks
// the host key recorded under the name (HostKeyAlias; "[host]:port" off port 22, the form
// `ssh-keyscan -p` writes). CheckHostIP=no: no second known_hosts lookup by address.
func sshPinOptions(rm remote) string {
	alias := rm.host
	if rm.port != "22" {
		alias = "[" + rm.host + "]:" + rm.port
	}
	// ConnectTimeout: a blackholed address would otherwise hold an attempt for the kernel's TCP timeout
	// (~2 min on Linux) before the next checked address is tried.
	return "-o CheckHostIP=no -o HostName=" + shJoin(rm.addr.String()) + " -o HostKeyAlias=" + shJoin(alias) + " -o ConnectTimeout=20"
}

// IsAncestor reports whether commit a is an ancestor of commit b (i.e. b
// fast-forwards from a). A "no" on two real commits means history diverged /
// was rewritten (e.g. a force-push) — the FSM surfaces that as history_rewritten.
func (r *Repo) IsAncestor(ctx context.Context, a, b string) (bool, error) {
	if !isFullSha(a) || !isFullSha(b) {
		return false, errors.New("git: is-ancestor requires full shas")
	}
	_, errb, err := r.run(ctx, nil, "merge-base", "--is-ancestor", a, b)
	if err == nil {
		return true, nil
	}
	// Exit code 1 = "not an ancestor" (a normal, non-error answer). Any other
	// failure (bad object, etc.) is a real error.
	if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() == 1 {
		return false, nil
	}
	return false, classifyErr(errb, err)
}

// CommitsBehind counts commits in to that are not in from (from "" → count all
// reachable from to).
func (r *Repo) CommitsBehind(ctx context.Context, from, to string) (int, error) {
	spec := to
	if from != "" {
		spec = from + ".." + to
	}
	out, errb, err := r.run(ctx, nil, "rev-list", "--count", spec)
	if err != nil {
		return 0, classifyErr(errb, err)
	}
	return strconv.Atoi(strings.TrimSpace(string(out)))
}

// CommitInfo is one sanitized commit summary for the diff preview.
type CommitInfo struct {
	Sha     string
	Author  string
	Subject string
}

// FileChange is one sanitized changed-file entry.
type FileChange struct {
	Status string
	Path   string
}

// DiffResult is the hostile-data-safe, capped pending-update preview.
type DiffResult struct {
	CommitsBehind int
	Commits       []CommitInfo
	Files         []FileChange
	Truncated     bool
}

const (
	maxDiffCommits = 50
	maxDiffFiles   = 200
	maxFieldLen    = 200
)

// Diff builds the pending-update preview between from and to. ALL fields are
// sanitized (strip NUL/CR/LF/ANSI, cap length) — the operator's session is the
// most privileged; an oversized/hostile diff must truncate, never OOM.
func (r *Repo) Diff(ctx context.Context, from, to string) (DiffResult, error) {
	var res DiffResult
	n, _ := r.CommitsBehind(ctx, from, to)
	res.CommitsBehind = n

	logSpec := to
	if from != "" {
		logSpec = from + ".." + to
	}
	out, errb, err := r.run(ctx, nil, "log", "--no-color", "-z",
		"--format=%H%x1f%an%x1f%s", "-n", itoa(maxDiffCommits+1), logSpec)
	if err != nil {
		return res, classifyErr(errb, err)
	}
	for _, rec := range splitNUL(out) {
		if len(res.Commits) >= maxDiffCommits {
			res.Truncated = true
			break
		}
		f := strings.Split(rec, "\x1f")
		if len(f) < 3 {
			continue
		}
		res.Commits = append(res.Commits, CommitInfo{
			Sha: sanitize(f[0])[:min(12, len(sanitize(f[0])))], Author: sanitize(f[1]), Subject: sanitize(f[2]),
		})
	}

	// name-status; from "" → all files new.
	var nargs []string
	if from == "" {
		nargs = []string{"ls-tree", "-r", "--name-only", "-z", to}
	} else {
		nargs = []string{"diff", "--no-textconv", "--no-ext-diff", "--no-color", "--name-status", "-z", from, to}
	}
	nout, nerr, e := r.run(ctx, nil, nargs...)
	if e != nil {
		return res, classifyErr(nerr, e)
	}
	parseNameStatus(string(nout), from == "", &res)
	return res, nil
}

func parseNameStatus(z string, allNew bool, res *DiffResult) {
	parts := strings.Split(z, "\x00")
	i := 0
	for i < len(parts) {
		if parts[i] == "" {
			i++
			continue
		}
		if len(res.Files) >= maxDiffFiles {
			res.Truncated = true
			return
		}
		if allNew {
			res.Files = append(res.Files, FileChange{Status: "A", Path: sanitize(parts[i])})
			i++
			continue
		}
		// diff -z name-status: status and path are separate NUL fields
		status := sanitize(parts[i])
		i++
		if i >= len(parts) {
			break
		}
		res.Files = append(res.Files, FileChange{Status: status, Path: sanitize(parts[i])})
		i++
	}
}

// archiveLimit bounds what a checkout reads from `git archive`: a guard for the disk, since the archive is
// streamed, never held in memory. A var so tests can lower it.
var archiveLimit int64 = 1 << 30

// ArchiveTo extracts the commit's tree into destDir by streaming `git archive` through an in-process tar
// reader that REJECTS symlinks/hardlinks/devices and confines every path under destDir (no worktree, no
// smudge, no hooks). A link already in destDir (a container made it) is never followed: the checkout fails
// with a *safefs.Error naming it. An entry whose slash-separated path relative to destDir satisfies skip is
// not written. A commit whose archive is larger than archiveLimit fails with an error naming the limit.
func (r *Repo) ArchiveTo(ctx context.Context, sha, destDir string, skip func(rel string) bool) error {
	if !isFullSha(sha) {
		return errors.New("git: archive requires a full commit sha")
	}
	actx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(actx, r.binary, append(r.hardenedFlags(), "archive", "--format=tar", sha)...) // #nosec G204 -- r.binary is "git" (Open); the argv is static flags and a full sha checked above; no shell
	cmd.Env = r.baseEnv()
	inOwnGroup(cmd)
	cmd.WaitDelay = gitWaitDelay
	var errb cappedBuffer
	errb.cap = 64 << 10
	cmd.Stderr = &errb
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return classifyErr(errb.b.Bytes(), err)
	}
	in := &limitedArchive{r: stdout, left: archiveLimit}
	xerr := extractTar(in, filepath.Clean(destDir), skip)
	if xerr == nil {
		// Padding may follow the tar end marker: read to the end (still bounded) so git exits cleanly.
		_, xerr = io.Copy(io.Discard, in)
	}
	if xerr != nil {
		cancel() // git may be blocked writing to a pipe nobody reads any more
	}
	werr := cmd.Wait()
	switch {
	case in.tooLarge:
		return fmt.Errorf("git: the commit's files are larger than %s, the checkout limit", sizeString(archiveLimit))
	case (xerr != nil || werr != nil) && ctx.Err() != nil:
		return ctx.Err() // the cut-off stream and the killed git are the cancel's doing
	case werr != nil && (xerr == nil || (cmd.ProcessState.Exited() && !cmd.ProcessState.Success())):
		// git failed on its own (a missing object, say): that, not the cut-off stream, is the cause. A
		// git that had already exited 0 when the cancel above came reports the cancel, not a failure.
		return classifyErr(errb.b.Bytes(), werr)
	}
	return xerr
}

// extractTar writes the regular files and directories of a tar stream under dest (see ArchiveTo).
// Containers can make links inside the directories they mount from dest, so every write goes through
// safefs: a link anywhere on an entry's path fails the checkout (naming the path) instead of being
// followed, and a file is replaced by a new one, never opened and rewritten in place.
func extractTar(r io.Reader, dest string, skip func(rel string) bool) error {
	tr := tar.NewReader(r)
	for {
		h, e := tr.Next()
		if e == io.EOF {
			return nil
		}
		if e != nil {
			return e
		}
		if h.Typeflag == tar.TypeXGlobalHeader || h.Typeflag == tar.TypeXHeader {
			continue // pax metadata, not a filesystem entry
		}
		if h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeDir {
			return fmt.Errorf("git: archive entry %q is not a regular file/dir (symlinks rejected)", h.Name)
		}
		// Cleaning against "/" keeps every entry inside dest (git never emits "..").
		rel := strings.TrimPrefix(path.Clean("/"+h.Name), "/")
		if rel == "" && h.Typeflag == tar.TypeReg {
			return fmt.Errorf("git: archive entry %q names no file", h.Name)
		}
		if rel == "" || (skip != nil && skip(rel)) {
			continue
		}
		if h.Typeflag == tar.TypeDir {
			if err := safefs.MkdirAll(dest, rel, 0o750); err != nil {
				return err
			}
			continue
		}
		// Each file is written whole; the archive as a whole is bounded by limitedArchive. No fsync: a
		// checkout writes thousands of files and a lost one is rewritten by the next deploy.
		mode := os.FileMode(h.Mode).Perm() & 0o755 // #nosec G115 -- only the permission bits are kept, and truncating the int64 can't change them
		if err := safefs.WriteFrom(dest, rel, tr, safefs.WriteOptions{Perm: mode, DirPerm: 0o750, NoSync: true}); err != nil {
			return err
		}
	}
}

// limitedArchive reads at most left bytes; reading past that sets tooLarge and fails.
type limitedArchive struct {
	r        io.Reader
	left     int64
	tooLarge bool
}

var errArchiveTooLarge = errors.New("git: archive too large")

func (l *limitedArchive) Read(p []byte) (int, error) {
	if l.left <= 0 {
		var one [1]byte
		n, err := l.r.Read(one[:])
		if n > 0 {
			l.tooLarge = true
			return 0, errArchiveTooLarge
		}
		return 0, err
	}
	if int64(len(p)) > l.left {
		p = p[:l.left]
	}
	n, err := l.r.Read(p)
	l.left -= int64(n)
	return n, err
}

// sizeString renders a byte count as whole GiB or MiB.
func sizeString(n int64) string {
	if n >= 1<<30 && n%(1<<30) == 0 {
		return fmt.Sprintf("%d GiB", n>>30)
	}
	return fmt.Sprintf("%d MiB", n>>20)
}

func sanitize(s string) string {
	var b strings.Builder
	for _, c := range s {
		if c == 0x1b || c == '\r' || c == '\n' || c == 0 || c < 0x20 {
			continue // strip ANSI ESC, CR, LF, NUL, control
		}
		b.WriteRune(c)
		if b.Len() >= maxFieldLen {
			break
		}
	}
	return b.String()
}

func ensureTrailingNL(s string) string {
	if strings.HasSuffix(s, "\n") {
		return s
	}
	return s + "\n"
}

// stripCR removes carriage returns from pasted credential material. A private key or known_hosts
// pasted into a browser <textarea> is submitted with CRLF line endings (per the HTML form spec),
// and OpenSSH rejects a key file containing '\r' as "invalid format" — which then surfaces as an
// opaque "authentication failed". Normalizing to LF fixes it.
func stripCR(s string) string { return strings.ReplaceAll(s, "\r", "") }

// shJoin single-quotes a path for safe embedding in GIT_SSH_COMMAND.
func shJoin(p string) string { return "'" + strings.ReplaceAll(p, "'", `'\''`) + "'" }

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
