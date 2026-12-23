package deploylog

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"

	"github.com/daboss2003/mooring/internal/safefs"
)

const (
	extLog  = ".log"
	extJSON = ".json"
	// maxSidecarBytes is the most of a sidecar List and Open read; Finish keeps one well within it
	// (maxErrorBytes and maxFieldBytes, at most six bytes each once JSON-escaped).
	maxSidecarBytes = 64 << 10
	// maxErrorBytes is the most of the error Meta.Error keeps (the log's result line keeps MaxLineBytes).
	maxErrorBytes = 4 << 10
	// maxFieldBytes is the most of Meta.Source, Actor and Commit a log keeps.
	maxFieldBytes = 256
)

// nameRe is a log or sidecar file name: a decimal id with no leading zero.
var nameRe = regexp.MustCompile(`^([1-9][0-9]{0,18})(\.log|\.json)$`)

// parseNames maps the id of every log or sidecar name in names to whether it has a .log; other names are
// left out.
func parseNames(names []string) map[int64]bool {
	found := map[int64]bool{}
	for _, name := range names {
		sm := nameRe.FindStringSubmatch(name)
		if sm == nil {
			continue
		}
		id, err := strconv.ParseInt(sm[1], 10, 64)
		if err != nil {
			continue // past MaxInt64
		}
		found[id] = found[id] || sm[2] == extLog
	}
	return found
}

func logName(id int64, ext string) string { return strconv.FormatInt(id, 10) + ext }

// rel is a file's path below the root, as safefs takes it.
func rel(app string, id int64, ext string) string { return app + "/" + logName(id, ext) }

func (s *Store) path(app string, id int64, ext string) string {
	return filepath.Join(s.root, app, logName(id, ext))
}

// ensureRoot creates the root, 0700. The root is Mooring's own path: it is resolved normally (a link to it
// is followed); links below it are refused.
func (s *Store) ensureRoot() error {
	if err := os.MkdirAll(s.root, 0o700); err != nil {
		return fmt.Errorf("deploy logs: %w", err)
	}
	if err := os.Chmod(s.root, 0o700); err != nil { // #nosec G302 -- a directory: 0700 is owner-only (x is needed to enter it)
		return fmt.Errorf("deploy logs: %w", err)
	}
	return nil
}

// writeMeta replaces m's sidecar (a new 0600 file renamed over the old name; a link there is refused).
func (s *Store) writeMeta(m Meta) error {
	b, err := json.Marshal(m)
	if err != nil {
		return fmt.Errorf("deploy logs: %w", err)
	}
	if err := safefs.WriteFile(s.root, rel(m.App, m.ID, extJSON), b, safefs.WriteOptions{Perm: 0o600}); err != nil {
		return s.fsError(err)
	}
	return nil
}

// readMeta is log id's sidecar, with ID, App and Bytes (size, the .log's) set from the log itself; a
// missing, unreadable or linked sidecar gives only those.
func (s *Store) readMeta(app string, id, size int64) Meta {
	var m Meta
	b, err := safefs.ReadFileLimit(s.root, rel(app, id, extJSON), maxSidecarBytes)
	if err != nil || json.Unmarshal(b, &m) != nil {
		m = Meta{}
	}
	m.ID, m.App, m.Bytes = id, app, size
	return m
}

// prune removes every log and sidecar but the newest Keep logs (found: id → has a .log, the new log
// included); a sidecar left without its log goes too. Intentional: failures are ignored — the new log is
// already being written and the next Begin tries again; a link at a name is refused by safefs.Remove and
// stays (nothing is removed through one).
func (s *Store) prune(app string, found map[int64]bool) {
	var logs []int64
	for id, hasLog := range found {
		if hasLog {
			logs = append(logs, id)
		}
	}
	sort.Slice(logs, func(i, j int) bool { return logs[i] > logs[j] })
	keep := map[int64]bool{}
	for _, id := range logs[:min(Keep, len(logs))] {
		keep[id] = true
	}
	for id := range found {
		if keep[id] {
			continue
		}
		_ = safefs.Remove(s.root, rel(app, id, extLog))
		_ = safefs.Remove(s.root, rel(app, id, extJSON))
	}
}

// abandon closes and removes a log Begin could not finish setting up.
func (s *Store) abandon(l *Log) {
	_ = l.f.Close() // the log is being thrown away
	_ = safefs.Remove(s.root, rel(l.meta.App, l.id, extLog))
	_ = safefs.Remove(s.root, rel(l.meta.App, l.id, extJSON))
}

// fsError words a safefs error for the deploy-log folder (safefs's own text speaks of an app directory).
func (s *Store) fsError(err error) error {
	var e *safefs.Error
	if !errors.As(err, &e) {
		return fmt.Errorf("deploy logs: %w", err)
	}
	p := s.root
	if e.Path != "" {
		p = filepath.Join(s.root, e.Path)
	}
	if errors.Is(e.Err, safefs.ErrSymlink) {
		return &pathError{msg: "deploy logs: " + p + " is a symbolic link; Mooring does not follow links there", err: e.Err}
	}
	return &pathError{msg: "deploy logs: " + e.Op + " " + p + ": " + e.Err.Error(), err: e.Err}
}

// pathError is an error with its own text that still matches its cause (errors.Is).
type pathError struct {
	msg string
	err error
}

func (e *pathError) Error() string { return e.msg }
func (e *pathError) Unwrap() error { return e.err }

// badApp is the error for an app name ValidApp refuses.
func badApp(app string) error {
	return errors.New("deploy logs: " + strconv.Quote(cutLine(app, 64)) + " is not an app name")
}
