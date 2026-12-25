// Package deploylog keeps the last Keep deploy logs of each app on disk: <root>/<app>/<id>.log (the
// deploy's output, masked and capped) with a <id>.json sidecar (Meta). A log is written as the deploy runs;
// one whose deploy never finished (Mooring stopped) has a sidecar with no Finished time.
package deploylog

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/daboss2003/mooring/internal/safefs"
)

const (
	// Keep is how many logs an app keeps: Begin removes the oldest beyond it, the new one included.
	Keep = 5
	// HeadBytes is how much of a log is written as the deploy runs; TailBytes is how much of what follows is
	// kept (the newest lines) and written by Finish, after a line that says how many lines were left out.
	HeadBytes = 2 << 20
	TailBytes = 2 << 20
	// MaxLineBytes is the most of one line a log keeps; a longer line is cut and ends in "…".
	MaxLineBytes = 16 << 10
	// MinSecretLen is the shortest secret value NewMasker masks: shorter values ("1", "true") would mask
	// ordinary text.
	MinSecretLen = 6
	// Redacted replaces a masked value.
	Redacted = "[redacted]"
)

// maxSecretBytes is the longest string NewMasker looks for. No line handed to a Log is longer: internal/web cuts
// deploy lines at 64 KiB before masking, so a longer value (or percent-encoded form) can't appear whole in one,
// and looking for it would only make the masker costly to build and to keep.
const maxSecretBytes = 64 << 10

// Outcomes of a finished deploy (Meta.Outcome); "" while the deploy runs or when it never finished.
const (
	OutcomeOK       = "ok"
	OutcomeProblems = "problems"
	OutcomeFailed   = "failed"
)

// ErrNotFound is what Open returns for an app or id with no log.
var ErrNotFound = errors.New("deploy log not found")

// appRe is an app slug, as Mooring's connect and preview slugs are.
var appRe = regexp.MustCompile(`^[a-z][a-z0-9-]{1,30}$`)

// ValidApp reports whether app is a well-formed app slug (the only names Store uses as a folder).
func ValidApp(app string) bool { return appRe.MatchString(app) }

// Meta describes one log; it is the <id>.json sidecar.
type Meta struct {
	ID       int64     `json:"id"`
	App      string    `json:"app"`
	Source   string    `json:"source"` // what started the deploy: manual, rollback, api, preview, webhook, …
	Actor    string    `json:"actor"`  // the user, or "webhook"
	Commit   string    `json:"commit"` // the full commit sha
	Rollback bool      `json:"rollback,omitempty"`
	AtOnce   bool      `json:"at_once,omitempty"` // "all at once" instead of paced
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished,omitzero"` // zero while running or when the deploy never finished
	Outcome  string    `json:"outcome,omitempty"` // OutcomeOK, OutcomeProblems, OutcomeFailed; "" = not finished
	Error    string    `json:"error,omitempty"`   // the failure, masked (OutcomeFailed)
	Lines    int       `json:"lines"`             // lines in the file, the left-out line and the final line excluded
	LeftOut  int       `json:"left_out,omitempty"`
	// HeadLines and HeadBytes are written once a line went to the tail: the lines in the head (header excluded)
	// and the size of the file then, header included. HeadBytes 0 = no line went to the tail (or a log written
	// before Mooring recorded them).
	HeadLines int   `json:"head_lines,omitempty"`
	HeadBytes int64 `json:"head_bytes,omitempty"`
	Bytes     int64 `json:"bytes"` // size of the .log file
}

// Unfinished reports whether m's deploy has not finished: it is running, or Mooring stopped during it.
func (m Meta) Unfinished() bool { return m.Finished.IsZero() }

// Store is the logs of every app under one root (<data_dir>/deploy-logs). The root and each app folder are
// 0700, every file 0600; a link in their place is refused. Safe for concurrent use; Begin for one app is
// expected to be called by one deploy at a time (Mooring runs one deploy at a time).
type Store struct {
	root string
}

// NewStore returns the Store at root; nothing is created until the first Begin.
func NewStore(root string) *Store { return &Store{root: root} }

// Root is the folder the Store keeps its logs in.
func (s *Store) Root() string { return s.root }

// Begin starts a new log for m.App with the next id (one more than the newest log's, 1 for the first), sets
// m.ID, writes the sidecar and the log's header lines, then removes the oldest logs beyond Keep. mask is
// applied to every line, and to the error Finish records (nil = no masking). now is the start time.
func (s *Store) Begin(m Meta, mask func(string) string, now time.Time) (*Log, error) {
	if !ValidApp(m.App) {
		return nil, badApp(m.App)
	}
	if err := s.ensureRoot(); err != nil {
		return nil, err
	}
	if err := safefs.EnsureDir(s.root, m.App, 0o700); err != nil {
		return nil, s.fsError(err)
	}
	names, err := safefs.ReadDirNames(s.root, m.App)
	if err != nil {
		return nil, s.fsError(err)
	}
	found := parseNames(names)
	var newest int64
	for id := range found {
		newest = max(newest, id)
	}
	if newest == math.MaxInt64 {
		return nil, errors.New("deploy logs: no id is left after " + logName(newest, extLog))
	}
	m.ID = newest + 1
	// O_EXCL: a new file only, never one (or a link) already at the name.
	f, err := os.OpenFile(s.path(m.App, m.ID, extLog), os.O_WRONLY|os.O_CREATE|os.O_EXCL|oNoFollow, 0o600) // #nosec G304 -- <root>/<valid slug>/<id>.log in the store's own 0700 folder; O_EXCL|O_NOFOLLOW never opens an existing file or a link
	if err != nil {
		return nil, fmt.Errorf("deploy logs: %w", err)
	}
	m.Source, m.Actor, m.Commit = cutLine(m.Source, maxFieldBytes), cutLine(m.Actor, maxFieldBytes), cutLine(m.Commit, maxFieldBytes)
	m.Started, m.Finished = now.UTC(), time.Time{}
	m.Outcome, m.Error, m.Lines, m.LeftOut, m.Bytes = "", "", 0, 0, 0
	l := &Log{
		store: s, id: m.ID, mask: mask, start: now,
		headMax: int64(headBytes), tailMax: tailBytes,
		meta: m, f: f,
	}
	if err := s.writeMeta(m); err != nil {
		s.abandon(l)
		return nil, err
	}
	// Intentional: the header is not masked — it holds only Mooring's own fields (slug, commit, source,
	// actor), and a secret value equal to one of them would hide which deploy the log is.
	if err := l.writeLocked(header(m)); err != nil {
		s.abandon(l)
		return nil, fmt.Errorf("deploy logs: %w", err)
	}
	found[m.ID] = true
	s.prune(m.App, found)
	return l, nil
}

// List returns app's logs, newest first; an app with none (or no folder) has none. A log whose sidecar is
// missing or unreadable is listed with only its ID and Bytes set.
func (s *Store) List(app string) ([]Meta, error) {
	if !ValidApp(app) {
		return nil, badApp(app)
	}
	names, err := safefs.ReadDirNames(s.root, app)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, s.fsError(err)
	}
	var logs []int64
	for id, hasLog := range parseNames(names) {
		if hasLog {
			logs = append(logs, id)
		}
	}
	sort.Slice(logs, func(i, j int) bool { return logs[i] > logs[j] })
	var out []Meta
	for _, id := range logs {
		fi, err := safefs.Lstat(s.root, rel(app, id, extLog))
		if err != nil || !fi.Mode().IsRegular() {
			continue // a link (or anything else) at the name is not a log; one removed since the listing is gone
		}
		out = append(out, s.readMeta(app, id, fi.Size()))
	}
	return out, nil
}

// Open returns the log id of app and its sidecar; the caller closes the reader. ErrNotFound when app or id
// has no log.
func (s *Store) Open(app string, id int64) (Meta, io.ReadCloser, error) {
	f, err := s.openLog(app, id)
	if err != nil {
		return Meta{}, nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close() // read-only and handed to nobody: closing it can lose nothing
		return Meta{}, nil, fmt.Errorf("deploy logs: %w", err)
	}
	return s.readMeta(app, id, fi.Size()), f, nil
}

// openLog opens the .log of log id of app for reading (a link or anything but a regular file at the name, or
// on the way, is refused). ErrNotFound when app or id has no log.
func (s *Store) openLog(app string, id int64) (*os.File, error) {
	if !ValidApp(app) {
		return nil, badApp(app)
	}
	if id <= 0 {
		return nil, ErrNotFound
	}
	f, err := safefs.Open(s.root, rel(app, id, extLog))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, ErrNotFound
		}
		return nil, s.fsError(err)
	}
	return f, nil
}

// RemoveApp removes app's folder and every log in it; no folder is not an error.
func (s *Store) RemoveApp(app string) error {
	if !ValidApp(app) {
		return badApp(app)
	}
	// os.RemoveAll never follows a link: one at <root>/<app> is removed itself, and so is one inside.
	if err := os.RemoveAll(filepath.Join(s.root, app)); err != nil {
		return fmt.Errorf("deploy logs: %w", err)
	}
	return nil
}

// Log is one deploy's log being written. Line and Finish never block the deploy on a slow disk for long and
// never fail it: the first write error stops the writing and is kept for Err.
type Log struct {
	store   *Store
	id      int64
	mask    func(string) string
	start   time.Time // Begin's now, monotonic reading included, for the duration Finish writes
	headMax int64
	tailMax int

	mu      sync.Mutex
	meta    Meta
	f       *os.File
	buf     []byte // one line and its newline, for a single write
	written int64  // bytes in the file
	tailing bool   // a line did not fit the head: every line from it on goes to the tail
	// tail[tailFrom:] is the kept tail, each line ending in '\n' (a line holds none of its own).
	tail     []byte
	tailFrom int
	lines    int
	leftOut  int
	done     bool
	err      error
}

// headBytes and tailBytes are HeadBytes and TailBytes; tests make them small.
var (
	headBytes = HeadBytes
	tailBytes = TailBytes
)

// ID is the log's id.
func (l *Log) ID() int64 { return l.id }

// Line masks line, cuts it at MaxLineBytes, and writes it (while the log is within HeadBytes) or keeps it
// among the last TailBytes of lines. The first line kept for the tail also records the head in the sidecar
// (Meta.HeadLines, HeadBytes). Safe for concurrent use. After Finish it does nothing.
func (l *Log) Line(line string) {
	if l.mask != nil {
		line = l.mask(line)
	}
	line = cutLine(oneLine(line), MaxLineBytes)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.done || l.err != nil {
		return
	}
	if !l.tailing && l.written+int64(len(line))+1 <= l.headMax {
		if l.writeLocked(line) == nil {
			l.lines++
		}
		return
	}
	if !l.tailing {
		l.tailing = true
		// The head is closed: the sidecar says where, so a Follower reads no further until Finish numbers what
		// follows. Finish keeps these fields.
		l.meta.HeadLines, l.meta.HeadBytes = l.lines, l.written
		if err := l.store.writeMeta(l.meta); err != nil {
			// The first error stops the writing: the file stays the head alone (Finish writes no tail), so no
			// reader ever finds a byte past HeadBytes it can't number.
			l.err = err
			return
		}
	}
	l.keepLocked(line)
}

// Finish writes the kept tail (after a "… <n> lines left out …" line when lines were left out), a final
// result line, and the sidecar with the outcome; errText (masked) is recorded for OutcomeFailed. now is the end
// time. A second Finish does nothing. It returns the first error the log met.
func (l *Log) Finish(outcome, errText string, now time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.done {
		return l.err
	}
	l.done = true
	if outcome != OutcomeOK && outcome != OutcomeProblems {
		outcome = OutcomeFailed
	}
	var errLine string
	if outcome == OutcomeFailed && errText != "" {
		if l.mask != nil {
			errText = l.mask(errText)
		}
		errLine = oneLine(errText)
	}
	if l.err == nil && l.leftOut > 0 {
		_ = l.writeLocked(leftOutLine(l.leftOut)) // a failure is kept in l.err
	}
	if l.err == nil && len(l.tail) > l.tailFrom {
		_ = l.writeRawLocked(l.tail[l.tailFrom:])
	}
	l.tail, l.tailFrom = nil, 0
	if l.err == nil {
		_ = l.writeLocked(resultLine(outcome, cutLine(errLine, MaxLineBytes), now, now.Sub(l.start)))
	}
	if err := l.f.Close(); err != nil && l.err == nil {
		l.err = err
	}
	m := l.meta
	m.Finished, m.Outcome, m.Error = now.UTC(), outcome, cutLine(errLine, maxErrorBytes)
	m.Lines, m.LeftOut, m.Bytes = l.lines, l.leftOut, l.written
	l.meta = m
	if err := l.store.writeMeta(m); err != nil && l.err == nil {
		l.err = err
	}
	return l.err
}

// Err is the first error the log met (nil when none).
func (l *Log) Err() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.err
}

// writeLocked writes line and a newline in one write. Caller holds l.mu (or owns l, in Begin).
func (l *Log) writeLocked(line string) error {
	l.buf = append(append(l.buf[:0], line...), '\n')
	return l.writeRawLocked(l.buf)
}

// writeRawLocked writes b; the first error is kept in l.err and stops every later write. Caller holds l.mu.
func (l *Log) writeRawLocked(b []byte) error {
	n, err := l.f.Write(b)
	l.written += int64(n)
	if err != nil && l.err == nil {
		l.err = err
	}
	return err
}

// keepLocked adds line to the tail and drops the oldest tail lines beyond l.tailMax, counting them as left
// out. Caller holds l.mu.
func (l *Log) keepLocked(line string) {
	l.tail = append(append(l.tail, line...), '\n')
	l.lines++
	for len(l.tail)-l.tailFrom > l.tailMax {
		l.tailFrom += bytes.IndexByte(l.tail[l.tailFrom:], '\n') + 1
		l.lines--
		l.leftOut++
	}
	// Move the kept lines to the front once the dropped ones are at least as large: copying is then paid
	// for by as many bytes of new lines, and the buffer stays within about twice the tail.
	if l.tailFrom > 0 && l.tailFrom >= len(l.tail)-l.tailFrom {
		n := copy(l.tail, l.tail[l.tailFrom:])
		l.tail, l.tailFrom = l.tail[:n], 0
	}
}

// NewMasker returns a mask for Begin: it replaces each secret value of MinSecretLen bytes or more with
// Redacted — as written, percent-encoded (query and path forms), and each line of a multi-line value on its
// own — longest first, then applies text (credential-shaped strings; nil = none). A form longer than 64 KiB
// is not looked for (maxSecretBytes).
func NewMasker(secrets []string, text func(string) string) func(string) string {
	cands := maskCandidates(secrets)
	var r *strings.Replacer
	if len(cands) > 0 {
		pairs := make([]string, 0, 2*len(cands))
		for _, c := range cands {
			pairs = append(pairs, c, Redacted)
		}
		r = strings.NewReplacer(pairs...)
	}
	switch {
	case r == nil && text == nil:
		return func(s string) string { return s }
	case r == nil:
		return text
	case text == nil:
		return r.Replace
	}
	return func(s string) string { return text(r.Replace(s)) }
}

// maskCandidates is the strings NewMasker replaces, longest first.
func maskCandidates(secrets []string) []string {
	seen := map[string]bool{}
	var cands []string
	// Intentional: a form longer than maxSecretBytes is left out, unmasked: no line a Log masks can hold it
	// whole (see maxSecretBytes); a value's shorter lines and forms are still masked.
	add := func(c string) {
		if len(c) <= maxSecretBytes && !seen[c] {
			seen[c] = true
			cands = append(cands, c)
		}
	}
	for _, v := range secrets {
		values := []string{v}
		if strings.IndexByte(v, '\n') >= 0 {
			values = strings.Split(v, "\n")
		}
		for _, c := range values {
			c = strings.TrimRight(c, "\r")
			// Intentional: a value of only spaces or tabs is not masked, whatever its length — it would
			// replace the indentation of every line. An escaped form is never shorter than c, so a c over the
			// cap is not escaped at all.
			if len(c) < MinSecretLen || len(c) > maxSecretBytes || strings.TrimSpace(c) == "" {
				continue
			}
			add(c)
			add(url.QueryEscape(c))
			add(url.PathEscape(c))
		}
	}
	// Longest first: strings.Replacer takes the first old string, in argument order, that matches at a
	// position, so a secret holding a shorter one is masked whole.
	sort.Slice(cands, func(i, j int) bool {
		if len(cands[i]) != len(cands[j]) {
			return len(cands[i]) > len(cands[j])
		}
		return cands[i] < cands[j]
	})
	return cands
}
