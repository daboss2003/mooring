package deploylog

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"

	"github.com/daboss2003/mooring/internal/safefs"
)

// followReadMax is the most of a log one Read takes in, so the lines it returns add up to no more. Every line
// a Log writes is far shorter (MaxLineBytes; the result line about as much).
const followReadMax = 256 << 10

// resultPrefix starts the line Finish writes last (resultLine).
var resultPrefix = []byte("result: ")

// followFilled, when set (tests only), runs in Read between its first read of the file and its read of the
// sidecar.
var followFilled func()

// FollowLine is one line of a log, numbered the way the dashboard's live output counts:
// 1 = the header (it stands for the opening "$ deploy …" line), 2 = the deploy's first line.
type FollowLine struct {
	N       int // the line's number; for the left-out line, the last line it stands for
	Text    string
	LeftOut int // > 0 only on the "… n lines left out …" line: it stands for lines N-LeftOut+1 … N
}

// Follower reads one log as it is written. One goroutine at a time.
type Follower struct {
	store    *Store
	app      string
	id       int64
	f        *os.File
	buf      []byte // followReadMax bytes, allocated at the first Read; pending is its front
	pending  []byte // bytes read and not handed out; they start a file line
	off      int64  // the file offset of the next byte to read
	fileLine int    // file lines handed out, the header included
	meta     Meta   // the last sidecar read; only ID and App until one is
	finished bool   // a finished sidecar was read: the file holds all it ever will
	done     bool
}

// Follow opens log id of app, as Open does (ErrNotFound, safefs, no links).
func (s *Store) Follow(app string, id int64) (*Follower, error) {
	f, err := s.openLog(app, id)
	if err != nil {
		return nil, err
	}
	return &Follower{store: s, app: app, id: id, f: f, meta: Meta{ID: id, App: app}}, nil
}

// Close closes the log.
func (f *Follower) Close() error { return f.f.Close() }

// Read returns the complete lines added since the last call (at most followReadMax = 256 KiB of them; call
// again at once while it returns lines), the sidecar, and done once every line has been returned and the log
// is finished. writerGone: the deploy is no longer running (Mooring stopped during it). Read then returns every
// byte left, a last line without its newline included, and reports done.
//
// While the log is unfinished, nothing past Meta.HeadBytes is returned (writerGone or not): what follows the
// head is Finish's, and only its sidecar numbers it. A finished log is returned to its last deploy line; its
// result line never is (m.Outcome and m.Error say how the deploy ended). m is the sidecar as last read, with
// ID and App the log's own.
func (f *Follower) Read(writerGone bool) (lines []FollowLine, m Meta, done bool, err error) {
	if f.done {
		return nil, f.meta, true, nil
	}
	eof, err := f.fill()
	if err != nil {
		return nil, f.meta, false, err
	}
	if followFilled != nil {
		followFilled()
	}
	// The file is read before the sidecar: whatever the sidecar says was already true of the bytes just read.
	if !f.finished {
		sm, ok := f.store.sidecar(f.app, f.id)
		switch {
		case ok:
			f.meta = sm
		case !writerGone:
			// Intentional: an unreadable sidecar returns nothing while the deploy runs. Without it, whether
			// lines went to the tail (and where the head ends) is unknown, so no line can be numbered safely;
			// the next Read tries again.
			return nil, f.meta, false, nil
		}
		if !f.meta.Unfinished() {
			f.finished = true
			// Finish writes the whole file before its sidecar: what the file holds now is all it will hold.
			if eof, err = f.fill(); err != nil {
				return nil, f.meta, false, err
			}
		}
	}
	m = f.meta
	limit := math.MaxInt // the last file line handed out
	var headEnd int64 = -1
	if f.finished {
		limit = 1 + min(max(m.Lines, 0), math.MaxInt-2)
		if m.LeftOut > 0 {
			limit++ // the left-out line
		}
	} else if m.HeadBytes > 0 {
		// Intentional: also when the writer is gone. Past HeadBytes are Finish's left-out line, tail and result
		// line, whose sidecar was never written (the disk filled, or Mooring stopped in between): they can't be
		// numbered, and the result line must never be returned.
		headEnd = m.HeadBytes
	}
	final := f.finished || writerGone // nothing more will be written
	start := f.off - int64(len(f.pending))
	i, atHeadEnd := 0, false
	for i < len(f.pending) && f.fileLine < limit {
		var text []byte
		next := bytes.IndexByte(f.pending[i:], '\n')
		if next >= 0 {
			text, next = f.pending[i:i+next], i+next+1
			if headEnd >= 0 && start+int64(next) > headEnd {
				atHeadEnd = true
				break
			}
			// Intentional: while the log is unfinished and never tailed, a last line that starts like the result
			// line is held back: Finish writes its result line before its sidecar. A deploy line that reads the
			// same is returned once anything follows it or the finished sidecar numbers it; with the writer gone
			// and no finished sidecar it is never returned.
			if !f.finished && headEnd < 0 && next == len(f.pending) && bytes.HasPrefix(text, resultPrefix) {
				break
			}
		} else {
			if i == 0 && len(f.pending) >= followReadMax {
				return nil, m, false, errors.New("deploy logs: " + rel(f.app, f.id, extLog) + " holds a line longer than any a log writes")
			}
			if !final || !eof || headEnd >= 0 {
				break // the rest of a line still being written
			}
			text, next = f.pending[i:], len(f.pending)
		}
		f.fileLine++
		n, leftOut := f.number(f.fileLine)
		lines = append(lines, FollowLine{N: n, Text: string(text), LeftOut: leftOut})
		i = next
	}
	f.pending = f.pending[i:]
	switch {
	case f.finished:
		done = f.fileLine >= limit || eof && len(f.pending) == 0
	case writerGone:
		done = eof || atHeadEnd
	}
	f.done = done
	return lines, m, done, nil
}

// number is the number of file line k (1 = the header). Once the finished sidecar says where the head ended
// and how many lines were left out, the left-out line takes the number of the last line it stands for and
// every line after it is shifted by as many. Otherwise (running, nothing left out, or a log written before
// Mooring recorded the head) a file line's number is its own.
func (f *Follower) number(k int) (n, leftOut int) {
	m := f.meta
	if !f.finished || m.HeadBytes <= 0 || m.LeftOut <= 0 || m.HeadLines < 0 || m.HeadLines > m.Lines ||
		m.LeftOut > math.MaxInt-1-m.Lines { // a sidecar no Log writes: no shift, and no overflow
		return k, 0
	}
	h := m.HeadLines
	switch {
	case k <= 1+h:
		return k, 0
	case k == 2+h:
		return 1 + h + m.LeftOut, m.LeftOut
	}
	return k - 1 + m.LeftOut, 0
}

// fill reads what the file holds past f.off onto f.pending, until followReadMax bytes are pending or the read
// reaches the file's end (eof).
func (f *Follower) fill() (eof bool, err error) {
	if f.buf == nil {
		f.buf = make([]byte, followReadMax)
	}
	n := copy(f.buf, f.pending)
	for n < len(f.buf) && !eof {
		r, rerr := f.f.Read(f.buf[n:])
		n += r
		f.off += int64(r)
		switch {
		case rerr == io.EOF || r == 0 && rerr == nil:
			eof = true
		case rerr != nil:
			err = fmt.Errorf("deploy logs: %w", rerr)
			eof = true
		}
	}
	f.pending = f.buf[:n]
	return eof, err
}

// sidecar reads log id's sidecar; ok is false when it can't be read (missing, a link, too large, not JSON).
// ID and App are set from the log itself, as readMeta sets them.
func (s *Store) sidecar(app string, id int64) (Meta, bool) {
	var m Meta
	b, err := safefs.ReadFileLimit(s.root, rel(app, id, extJSON), maxSidecarBytes)
	if err != nil || json.Unmarshal(b, &m) != nil {
		return Meta{}, false
	}
	m.ID, m.App = id, app
	return m, true
}
