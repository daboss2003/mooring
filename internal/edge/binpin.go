package edge

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daboss2003/mooring/internal/store"
)

// The record of the Mooring-owned Caddy builds. Mooring writes the SHA-256 of every build it installs
// at <data_dir>/bin/caddy to <data_dir>/bin/caddy.sums, with an HMAC keyed from the master key, and
// BinPin never returns a file at bin/caddy or bin/caddy.bak whose digest is not in a record that
// verifies. A process that can only write files under data_dir (a path traversal, a restore bug) can
// replace the binary and the record, but cannot make a record that verifies. The system caddy is not
// covered: it is root-owned, read-only to the service, and updated by apt.
const (
	caddySumsRel     = "bin/caddy.sums"
	ownedCaddyBakRel = "bin/caddy.bak"

	// caddySumsLabel separates the record's key from every other use of the master key.
	caddySumsLabel = "mooring edge caddy sums v1"

	sumsHeader      = "mooring caddy sums v1\n"
	sumsEntryPrefix = "sha256 "
	sumsMACPrefix   = "hmac-sha256 "
	// maxSumsEntries: the build in place and the previous one. Four leaves room without letting a
	// record list many builds.
	maxSumsEntries = 4
	// maxCaddySumsSize bounds a read of the record (a full one is under 400 bytes).
	maxCaddySumsSize = 1024

	// maxOwnedCaddySize bounds what is hashed: a build is about 50 MB and a download is capped at
	// 256 MiB, so a larger file at the path is not a build Mooring installed.
	maxOwnedCaddySize = 512 << 20

	// binLockWait bounds the wait for another install's swap (a hash of two builds and a rename).
	binLockWait = 2 * time.Minute
)

// CaddySumsPath is the record of the Mooring-owned Caddy builds: <dataDir>/bin/caddy.sums.
func CaddySumsPath(dataDir string) string { return filepath.Join(dataDir, caddySumsRel) }

// Why a file at bin/caddy is refused (BinRefusal.Reason, BinStatus.Reason). Fixed texts: none carries
// a key, a mac or file content.
const (
	RefusedNotRecorded     = "its SHA-256 is not in the record of builds Mooring installed (bin/caddy.sums)"
	RefusedNoRecord        = "the record of builds Mooring installed (bin/caddy.sums) is missing"
	RefusedRecordForged    = "the record of builds Mooring installed (bin/caddy.sums) was not written with this server's encryption_key"
	RefusedRecordLeakedKey = "the record of builds Mooring installed (bin/caddy.sums) was made with a key declared leaked (encryption_key_previous) and is no longer trusted"
	RefusedRecordNextKey   = "the record of builds Mooring installed (bin/caddy.sums) was recorded under the encryption_key the next restart uses"
	RefusedRecordMalformed = "the record of builds Mooring installed (bin/caddy.sums) is not a valid record"
	RefusedNotRegular      = "it is not a regular, non-empty, executable file (a symlink is refused)"
	RefusedWritable        = "it is writable by its group or by everyone"
	RefusedOwner           = "it is owned by an account other than the service user or root"
	RefusedUnreadable      = "it can't be read"
	RefusedBinDir          = "the bin directory is not a directory (a symlink is refused)"
)

var (
	errSumsMalformed = errors.New("edge: the Caddy build record is not in its exact format")
	errSumsForged    = errors.New("edge: the Caddy build record's mac was made with another key")
)

// ErrRecordNextKey: an install through a pin whose record verifies only under BinPinOptions.NextKey (between
// `mooring setup` after a change of encryption_key and the restart that loads it). Nothing was installed or
// recorded; an install works again once Mooring runs with that key.
var ErrRecordNextKey = errors.New("edge: the Caddy build record was recorded under the encryption_key the next restart uses; no build is installed until Mooring restarts")

// deriveCaddySumsKey derives the record's mac key from the master key the way DeriveLBCookieSecret
// derives the edge's cookie secret: HMAC-SHA256(master, label).
func deriveCaddySumsKey(master []byte) []byte {
	m := hmac.New(sha256.New, master)
	m.Write([]byte(caddySumsLabel))
	return m.Sum(nil)
}

func isDigest(s string) bool {
	if len(s) != 2*sha256.Size {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// formatCaddySums is the record for sums under macKey: the header, one "sha256 <hex>" line per digest
// in ascending order without repeats, then "hmac-sha256 <hex>" over every byte before that line.
func formatCaddySums(sums []string, macKey []byte) []byte {
	sorted := append([]string(nil), sums...)
	sort.Strings(sorted)
	var b bytes.Buffer
	b.WriteString(sumsHeader)
	for i, s := range sorted {
		if i > 0 && s == sorted[i-1] {
			continue
		}
		b.WriteString(sumsEntryPrefix + s + "\n")
	}
	m := hmac.New(sha256.New, macKey)
	m.Write(b.Bytes())
	b.WriteString(sumsMACPrefix + hex.EncodeToString(m.Sum(nil)) + "\n")
	return b.Bytes()
}

// parseCaddySums reads a record. It accepts only the exact bytes formatCaddySums writes: the header,
// at most maxSumsEntries digests in strictly ascending order (so none repeats), the mac line last and
// nothing after it. It returns the digests and the index in macKeys of the key that made the mac.
// errSumsMalformed: not that form. errSumsForged: that form, but no key in macKeys made the mac.
func parseCaddySums(rec []byte, macKeys [][]byte) (sums []string, keyIdx int, err error) {
	// len(rec) == len(sumsHeader) is the header alone: its newline is the header's, there is no mac line.
	if len(rec) > maxCaddySumsSize || len(rec) <= len(sumsHeader) || !bytes.HasPrefix(rec, []byte(sumsHeader)) || !bytes.HasSuffix(rec, []byte("\n")) {
		return nil, 0, errSumsMalformed
	}
	lines := strings.Split(string(rec[len(sumsHeader):len(rec)-1]), "\n")
	last := len(lines) - 1
	if last > maxSumsEntries {
		return nil, 0, errSumsMalformed
	}
	for i, l := range lines[:last] {
		d, ok := strings.CutPrefix(l, sumsEntryPrefix)
		if !ok || !isDigest(d) || (i > 0 && d <= sums[i-1]) {
			return nil, 0, errSumsMalformed
		}
		sums = append(sums, d)
	}
	macHex, ok := strings.CutPrefix(lines[last], sumsMACPrefix)
	if !ok || !isDigest(macHex) {
		return nil, 0, errSumsMalformed
	}
	got, _ := hex.DecodeString(macHex)
	body := rec[:len(rec)-len(sumsMACPrefix)-len(macHex)-1]
	for i, k := range macKeys {
		m := hmac.New(sha256.New, k)
		m.Write(body)
		if hmac.Equal(got, m.Sum(nil)) {
			return sums, i, nil
		}
	}
	return nil, 0, errSumsForged
}

// AdoptionMarker remembers, outside <data_dir>/bin, that this installation has had a build record.
// BinPin.Init records the builds it finds only while the marker is unset, so deleting the record never
// makes Mooring record whatever is in bin/ again.
type AdoptionMarker interface {
	// Initialised reports whether the marker is set. An error is never "not set".
	Initialised(ctx context.Context) (bool, error)
	MarkInitialised(ctx context.Context) error
}

// caddySumsSetting is the settings row NewSettingsAdoptionMarker keeps.
const caddySumsSetting = "edge_caddy_sums_initialised"

type settingsMarker struct{ db *store.DB }

// NewSettingsAdoptionMarker keeps the marker as a row of the settings table in Mooring's database.
func NewSettingsAdoptionMarker(db *store.DB) AdoptionMarker { return settingsMarker{db} }

var errNoMarkerDB = errors.New("edge: no database for the Caddy build record marker")

func (m settingsMarker) Initialised(ctx context.Context) (bool, error) {
	if m.db == nil || m.db.DB == nil {
		return false, errNoMarkerDB
	}
	var v string
	err := m.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, caddySumsSetting).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("edge: read the Caddy build record marker: %w", err)
	}
	return true, nil
}

func (m settingsMarker) MarkInitialised(ctx context.Context) error {
	if m.db == nil || m.db.DB == nil {
		return errNoMarkerDB
	}
	_, err := m.db.ExecContext(ctx, `INSERT INTO settings (key, value) VALUES (?, '1') ON CONFLICT(key) DO NOTHING`, caddySumsSetting)
	return err
}

// BinState is what BinPin found at <data_dir>/bin/caddy.
type BinState int

const (
	BinNotInstalled BinState = iota // no file there
	BinVerified                     // a build Mooring recorded
	BinRefused                      // a file there that is never run
)

// BinStatus is the state of the Mooring-owned Caddy build.
type BinStatus struct {
	State  BinState
	Path   string // <data_dir>/bin/caddy
	Digest string // the file's SHA-256 (hex); "" when it was not hashed
	Reason string // why it is refused (one of the Refused* texts)
	Using  string // the Caddy the edge runs instead or as a result: Path, Path+".bak", the system caddy, or ""
}

// BinRefusal is a file at the owned build's path that Mooring refuses to run.
type BinRefusal struct {
	Path   string
	Digest string // "" when the file was not hashed (a symlink, an unreadable file)
	Reason string
	Using  string // what the edge runs instead: the previous build, the system caddy, or "" (none)
}

func (r BinRefusal) String() string {
	s := r.Path + ": " + r.Reason
	if r.Digest != "" {
		s += " (sha256 " + r.Digest + ")"
	}
	return s
}

// BinPinOptions configures NewBinPin.
type BinPinOptions struct {
	DataDir     string // the owned build is <DataDir>/bin/caddy
	Key         []byte // the master key (encryption_key, decoded): 32 bytes
	PreviousKey []byte // encryption_key_previous, decoded; nil when not set
	// LeakedKey is a key declared leaked (encryption_key_previous after a leak), decoded; nil when none. It
	// only names why a record is refused (RefusedRecordLeakedKey): a record it made never verifies.
	LeakedKey []byte
	// NextKey, when set, gives the key the next start of the service will run with (config.yaml's
	// encryption_key as it is now), or nil. It is asked only for a record that no other key verifies, and
	// only names the refusal of a build a record it made lists (RefusedRecordNextKey); a file that record
	// does not list is RefusedNotRecorded. Every file is refused until the pin is made with that key.
	NextKey func() []byte
	Log     *slog.Logger
	// OnRefused runs once for each distinct refused file (digest and reason) at bin/caddy, and again for
	// the same file only after OnCleared. OnCleared runs when, after a refusal, bin/caddy is a recorded
	// build again or is gone. Both run on one goroutine, in order, never on the caller of Resolve.
	OnRefused func(BinRefusal)
	OnCleared func()
}

// BinPin decides which Caddy the edge may run. A nil *BinPin never uses a Mooring-owned build.
type BinPin struct {
	dataDir   string
	keys      [][]byte // record mac keys: [0] the current key's, [1] the previous key's
	leaked    []byte   // the mac key of a key declared leaked: names a refusal, never accepts
	nextKey   func() []byte
	log       *slog.Logger
	onRefused func(BinRefusal)
	onCleared func()
	// settle: a digest is reused only when it was computed at least this long after the file's last
	// change (ctime). Timestamps are coarse (a kernel tick, a second on some filesystems): a rewrite in
	// the same instant as the hash would otherwise keep the file's identity.
	settle time.Duration

	hashed atomic.Int64 // files hashed by verdict (tests)

	mu       sync.Mutex
	cache    map[string]hashEntry // by path under dataDir
	reported map[string]bool      // refusals handed to onRefused since the last clear
	queue    []func()
	draining bool
	idle     *sync.Cond
}

type hashEntry struct {
	id      fileID
	digest  string
	settled bool
}

// NewBinPin returns the guard for dataDir's owned build.
func NewBinPin(opt BinPinOptions) (*BinPin, error) {
	if opt.DataDir == "" {
		return nil, errors.New("edge: no data_dir for the Mooring-owned caddy")
	}
	if len(opt.Key) != 32 {
		return nil, errors.New("edge: the Caddy build record needs the 32-byte encryption_key")
	}
	p := &BinPin{dataDir: opt.DataDir, keys: [][]byte{deriveCaddySumsKey(opt.Key)}, nextKey: opt.NextKey, log: opt.Log,
		onRefused: opt.OnRefused, onCleared: opt.OnCleared, settle: 2 * time.Second,
		cache: map[string]hashEntry{}, reported: map[string]bool{}}
	if opt.PreviousKey != nil {
		if len(opt.PreviousKey) != 32 {
			return nil, errors.New("edge: encryption_key_previous must be 32 bytes")
		}
		p.keys = append(p.keys, deriveCaddySumsKey(opt.PreviousKey))
	}
	if opt.LeakedKey != nil {
		if len(opt.LeakedKey) != 32 {
			return nil, errors.New("edge: a key declared leaked must be 32 bytes")
		}
		p.leaked = deriveCaddySumsKey(opt.LeakedKey)
	}
	if p.log == nil {
		p.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	p.idle = sync.NewCond(&p.mu)
	return p, nil
}

func systemCaddy() string {
	if p, err := exec.LookPath("caddy"); err == nil {
		return p
	}
	return ""
}

// Resolve returns the Caddy binary the edge runs, for every use (the launch, version, list-modules,
// validate):
//   - bin/caddy is a build in the record: bin/caddy;
//   - nothing at bin/caddy: the system caddy on PATH;
//   - anything else at bin/caddy (see the Refused* reasons): it is reported (OnRefused) and never
//     returned; bin/caddy.bak when THAT is a build in the record, else the system caddy.
//
// "" when there is none. A nil pin returns the system caddy.
//
// Intentional: the file is checked, then run by path: between the two a process that can rename files
// in <data_dir>/bin (0700, the service user's) could put another file at the path. Running the checked
// descriptor (/proc/self/fd) instead is not done: the child would see its own binary as a path only it
// can resolve, a root caller (doctor, setup) that drops to the service user can't open its own
// /proc/self/fd after the uid change, and every caller passes the binary as a path. The window is the
// time between this call's stat and the caller's exec.
func (p *BinPin) Resolve() string { return p.Status().Using }

// Status reports the owned build's state and what the edge runs. It reports a refusal like Resolve.
func (p *BinPin) Status() BinStatus {
	if p == nil {
		return BinStatus{State: BinNotInstalled, Using: systemCaddy()}
	}
	owned := OwnedCaddyPath(p.dataDir)
	st := BinStatus{Path: owned}
	p.mu.Lock()
	defer p.mu.Unlock()
	sums, next, recReason := p.loadRecord()
	present, digest, reason := p.verdict(ownedCaddyRel, sums, next, recReason)
	switch {
	case !present:
		st.State = BinNotInstalled
	case reason == "":
		st.State, st.Digest, st.Using = BinVerified, digest, owned
	default:
		st.State, st.Digest, st.Reason = BinRefused, digest, reason
		if ok, _, why := p.verdict(ownedCaddyBakRel, sums, next, recReason); ok && why == "" {
			st.Using = filepath.Join(p.dataDir, ownedCaddyBakRel)
		}
	}
	if st.Using == "" {
		st.Using = systemCaddy()
	}
	if st.State != BinRefused {
		if len(p.reported) > 0 {
			p.reported = map[string]bool{}
			p.log.Info("edge: the Mooring-owned Caddy build is no longer refused", "path", owned)
			if p.onCleared != nil {
				p.enqueue(p.onCleared)
			}
		}
		return st
	}
	if key := st.Reason + "\x00" + st.Digest; !p.reported[key] {
		p.reported[key] = true
		r := BinRefusal{Path: owned, Digest: st.Digest, Reason: st.Reason, Using: st.Using}
		if st.Reason == RefusedRecordNextKey {
			// Intentional: Info, not Warn, for a refusal all the same: `mooring setup` recorded this build
			// under the key config.yaml holds now, and it runs once Mooring restarts with that key.
			p.log.Info("edge: not running the file at the Mooring-owned Caddy build's path until Mooring restarts: it was recorded under the encryption_key the next restart uses",
				"path", owned, "sha256", st.Digest, "using", st.Using)
		} else {
			p.log.Warn("edge: refusing to run the file at the Mooring-owned Caddy build's path", "path", owned,
				"sha256", st.Digest, "reason", st.Reason, "using", st.Using)
		}
		if p.onRefused != nil {
			p.enqueue(func() { p.onRefused(r) })
		}
	}
	return st
}

// RecordRefusal is why the record of installed builds verifies under none of the pin's keys (one of the
// RefusedRecord* texts, or RefusedNoRecord); "" when it verifies. It reads the record only: no file in
// bin/ is hashed, and nothing is logged, reported (OnRefused) or written. A nil pin: "".
func (p *BinPin) RecordRefusal() string {
	if p == nil {
		return ""
	}
	_, _, _, reason := p.readRecord()
	return reason
}

// enqueue hands f to the hook goroutine. Caller holds p.mu.
func (p *BinPin) enqueue(f func()) {
	p.queue = append(p.queue, f)
	if !p.draining {
		p.draining = true
		go p.drain()
	}
}

func (p *BinPin) drain() {
	for {
		p.mu.Lock()
		if len(p.queue) == 0 {
			p.draining = false
			p.idle.Broadcast()
			p.mu.Unlock()
			return
		}
		f := p.queue[0]
		p.queue = p.queue[1:]
		p.mu.Unlock()
		f()
	}
}

// waitHooks returns once every hook queued so far has run (tests).
func (p *BinPin) waitHooks() {
	p.mu.Lock()
	for p.draining {
		p.idle.Wait()
	}
	p.mu.Unlock()
}

// loadRecord reads the record: its digests, or the reason nothing verifies. next holds the digests of a
// record only NextKey verifies (reason RefusedRecordNextKey): they never make a file a recorded build.
// Never cached: it is under maxCaddySumsSize, and another process (`mooring setup`) may have replaced it.
func (p *BinPin) loadRecord() (sums, next map[string]bool, reason string) {
	list, _, nextList, reason := p.readRecord()
	set := func(l []string) map[string]bool {
		m := make(map[string]bool, len(l))
		for _, s := range l {
			m[s] = true
		}
		return m
	}
	if reason != "" {
		return nil, set(nextList), reason
	}
	return set(list), nil, ""
}

// readRecord reads the record: its digests and the index in p.keys of the key that verifies it, or the
// reason none does. next is the record's digests when only NextKey verifies it (RefusedRecordNextKey);
// nil otherwise.
func (p *BinPin) readRecord() (sums []string, keyIdx int, next []string, reason string) {
	f, err := openNoFollow(CaddySumsPath(p.dataDir))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, 0, nil, RefusedNoRecord
	}
	if err != nil {
		return nil, 0, nil, RefusedRecordMalformed // a symlink, or unreadable
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil, 0, nil, RefusedRecordMalformed
	}
	b, err := io.ReadAll(io.LimitReader(f, maxCaddySumsSize+1))
	if err != nil {
		return nil, 0, nil, RefusedRecordMalformed
	}
	sums, keyIdx, err = parseCaddySums(b, p.keys)
	switch {
	case errors.Is(err, errSumsForged):
		if p.leaked != nil {
			if _, _, lerr := parseCaddySums(b, [][]byte{p.leaked}); lerr == nil {
				return nil, 0, nil, RefusedRecordLeakedKey
			}
		}
		if p.nextKey != nil {
			if k := p.nextKey(); len(k) == 32 {
				if list, _, nerr := parseCaddySums(b, [][]byte{deriveCaddySumsKey(k)}); nerr == nil {
					return nil, 0, list, RefusedRecordNextKey
				}
			}
		}
		return nil, 0, nil, RefusedRecordForged
	case err != nil:
		return nil, 0, nil, RefusedRecordMalformed
	}
	return sums, keyIdx, nil, ""
}

// verdict checks the file at rel (bin/caddy or bin/caddy.bak) against the record. present=false: no
// file. reason "" = a recorded build; otherwise why it is refused. A record only NextKey verifies
// (recReason RefusedRecordNextKey, its digests in next) refuses every file: one it lists with that
// reason, any other as not recorded. Caller holds p.mu.
func (p *BinPin) verdict(rel string, sums, next map[string]bool, recReason string) (present bool, digest, reason string) {
	digest, reason, present = p.inspect(rel)
	if !present || reason != "" {
		return present, digest, reason
	}
	if recReason == RefusedRecordNextKey && !next[digest] {
		return true, digest, RefusedNotRecorded
	}
	if recReason != "" {
		return true, digest, recReason
	}
	if !sums[digest] {
		return true, digest, RefusedNotRecorded
	}
	return true, digest, ""
}

// inspect opens the file at rel without following a symlink, checks that it is a regular, non-empty,
// executable file that only the service user or root can write, and returns its SHA-256 — from the
// cache when the file is the same unchanged one (device, inode, size, mode, owner, mtime, ctime) hashed
// before. Caller holds p.mu.
func (p *BinPin) inspect(rel string) (digest, reason string, present bool) {
	if fi, err := os.Lstat(filepath.Join(p.dataDir, "bin")); errors.Is(err, fs.ErrNotExist) {
		return "", "", false
	} else if err != nil {
		return "", RefusedUnreadable, true
	} else if !fi.IsDir() {
		return "", RefusedBinDir, true
	}
	path := filepath.Join(p.dataDir, rel)
	lfi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", "", false
	}
	if err != nil {
		return "", RefusedUnreadable, true
	}
	if !lfi.Mode().IsRegular() {
		return "", RefusedNotRegular, true
	}
	f, err := openNoFollow(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", "", false
	}
	if err != nil {
		if isSymlinkErr(err) {
			return "", RefusedNotRegular, true
		}
		return "", RefusedUnreadable, true
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", RefusedUnreadable, true
	}
	switch {
	case !fi.Mode().IsRegular() || fi.Size() == 0 || fi.Mode().Perm()&0o111 == 0:
		return "", RefusedNotRegular, true
	case fi.Mode().Perm()&0o022 != 0:
		return "", RefusedWritable, true
	case !ownerAllowed(fi):
		return "", RefusedOwner, true
	case fi.Size() > maxOwnedCaddySize:
		return "", RefusedNotRecorded, true
	}
	id, haveID := fileIdentity(fi)
	if e, ok := p.cache[path]; ok && haveID && e.settled && e.id == id {
		return e.digest, "", true
	}
	hashedAt := time.Now()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxOwnedCaddySize+1)); err != nil {
		return "", RefusedUnreadable, true
	}
	p.hashed.Add(1)
	digest = hex.EncodeToString(h.Sum(nil))
	after, err := f.Stat()
	if err != nil {
		return "", RefusedUnreadable, true
	}
	if id2, ok := fileIdentity(after); haveID && ok && id2 == id {
		p.cache[path] = hashEntry{id: id, digest: digest, settled: hashedAt.Sub(id.changed()) >= p.settle}
	} else {
		// Written while it was read (or no identity on this OS): the digest stands for this read only.
		delete(p.cache, path)
	}
	return digest, "", true
}

// Init prepares the record when the service starts (never `mooring doctor` or `mooring setup`):
//   - a record that verifies under the current key: nothing to do;
//   - one that verifies only under the previous key (encryption_key was rotated): written again under
//     the current key;
//   - one that verifies under neither, or is malformed: left alone. Every file in bin/ is refused until
//     an install (`sudo mooring setup`, the DNS plugin install) writes a new record;
//   - one that verifies only under NextKey: left alone, and every file in bin/ is refused until Mooring
//     restarts with that key; an install through this pin is refused meanwhile;
//   - no record, and marker says the installation never had one: the builds found at bin/caddy and
//     bin/caddy.bak (installed before records existed) are recorded, once, and logged;
//   - no record, and the marker is set, unreadable or nil: nothing is recorded (the record was deleted).
//     An unreadable marker (no database, a failed read) is logged and returned as an error.
//
// The marker is set whenever Init leaves without an error. After an error the pin still works: Resolve
// refuses whatever the record does not cover. A nil pin does nothing.
func (p *BinPin) Init(ctx context.Context, marker AdoptionMarker) error {
	if p == nil {
		return nil
	}
	root, err := openRefreshRoot(p.dataDir)
	if errors.Is(err, fs.ErrNotExist) {
		// No data_dir/bin: no build and no record. A later install starts the record.
		return markInitialised(ctx, marker)
	}
	if err != nil {
		return fmt.Errorf("edge: open %s/bin: %w", p.dataDir, err)
	}
	defer root.Close()
	unlock, err := lockBinDir(ctx, root)
	if err != nil {
		return err
	}
	defer unlock()
	sums, keyIdx, _, reason := p.readRecord()
	switch reason {
	case "":
		if keyIdx != 0 {
			if err := writeCaddySums(root, sums, p.keys[0], nil); err != nil {
				return fmt.Errorf("edge: write the Caddy build record under the current encryption_key: %w", err)
			}
			p.log.Info("edge: the Caddy build record was made with encryption_key_previous; wrote it again with encryption_key",
				"path", CaddySumsPath(p.dataDir))
		}
	case RefusedRecordNextKey:
		p.log.Info("edge: the Caddy build record was recorded under the encryption_key the next restart uses; the files in the bin directory are not run until Mooring restarts",
			"path", CaddySumsPath(p.dataDir))
	case RefusedNoRecord:
		if marker == nil {
			return nil
		}
		done, err := marker.Initialised(ctx)
		if err != nil {
			// An unreadable marker is never "not set": nothing is recorded and the marker is left as it is.
			p.log.Warn("edge: the Caddy build record is missing and the database can't say whether this installation has had one; recording nothing, the files in the bin directory are not run",
				"path", CaddySumsPath(p.dataDir), "err", err)
			return err
		}
		if done {
			p.log.Warn("edge: the Caddy build record is missing; the files in the bin directory are not run until a build is installed again (sudo mooring setup --yes)",
				"path", CaddySumsPath(p.dataDir))
			return nil
		}
		var adopt, names []string
		p.mu.Lock()
		for _, rel := range []string{ownedCaddyRel, ownedCaddyBakRel} {
			if digest, why, present := p.inspect(rel); present && why == "" {
				adopt, names = append(adopt, digest), append(names, filepath.Base(rel))
			} else if present {
				p.log.Warn("edge: not recording a file in the bin directory", "file", filepath.Join(p.dataDir, rel), "reason", why)
			}
		}
		p.mu.Unlock()
		if err := writeCaddySums(root, adopt, p.keys[0], nil); err != nil {
			return fmt.Errorf("edge: write the Caddy build record: %w", err)
		}
		if len(adopt) > 0 {
			p.log.Info("edge: recorded the Caddy build installed before this release; from now on only recorded builds are run",
				"files", strings.Join(names, ","), "sha256", strings.Join(adopt, ","), "record", CaddySumsPath(p.dataDir))
		}
	default:
		p.log.Warn("edge: the Caddy build record does not verify; the files in the bin directory are not run until a build is installed again (sudo mooring setup --yes)",
			"path", CaddySumsPath(p.dataDir), "reason", reason)
	}
	return markInitialised(ctx, marker)
}

func markInitialised(ctx context.Context, marker AdoptionMarker) error {
	if marker == nil {
		return nil
	}
	if err := marker.MarkInitialised(ctx); err != nil {
		return fmt.Errorf("edge: set the Caddy build record marker: %w", err)
	}
	return nil
}

// recordInstall updates the record for an install of the download at tmp (whose SHA-256 was digest when
// it was written) BEFORE the swap: the new record holds the download's digest and the digest of the
// build that will be at bin/caddy.bak after it. keepCurrent reports that bin/caddy is a recorded build,
// to be kept as bin/caddy.bak; a file there that the record does not cover is not kept (the rename
// replaces it) and never recorded. Then bin/caddy.bak stays when it is a recorded build and is removed
// otherwise. The caller holds the bin lock.
func (p *BinPin) recordInstall(root *os.Root, tmp, digest string, owner *Owner) (keepCurrent bool, err error) {
	if !downloadIntact(root, tmp, digest) {
		return false, errDownloadChanged
	}
	sums, _, why := p.loadRecord() // no valid record: nothing on disk is carried over
	if why == RefusedRecordNextKey {
		// Intentional: refused, not written over under this process's key. `mooring setup` recorded the
		// build in place under the key the next start runs with; a record under the key in use now would
		// be refused after that restart (and is, when that key is declared leaked).
		return false, ErrRecordNextKey
	}
	keep := []string{digest}
	if cur, ok := hashInRoot(root, ownedCaddyRel); ok && sums[cur] {
		keep, keepCurrent = append(keep, cur), true
	} else if bak, ok := hashInRoot(root, ownedCaddyBakRel); ok && sums[bak] {
		keep = append(keep, bak)
	} else if err := root.Remove(ownedCaddyBakRel); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, fmt.Errorf("edge: remove the unrecorded %s: %w", ownedCaddyBakRel, err)
	}
	if err := writeCaddySums(root, keep, p.keys[0], owner); err != nil {
		return false, fmt.Errorf("edge: write the Caddy build record: %w", err)
	}
	return keepCurrent, nil
}

// recordedIn reports whether the file at rel is a build in the record.
func (p *BinPin) recordedIn(root *os.Root, rel string) bool {
	sums, _, _ := p.loadRecord()
	d, ok := hashInRoot(root, rel)
	return ok && sums[d]
}

// hashInRoot returns the SHA-256 of the regular file at rel in root (a symlink is refused).
func hashInRoot(root *os.Root, rel string) (string, bool) {
	fi, err := root.Lstat(rel)
	if err != nil || !fi.Mode().IsRegular() {
		return "", false
	}
	f, err := root.Open(rel)
	if err != nil {
		return "", false
	}
	defer f.Close()
	// os.Root follows a symlink that stays inside data_dir: the file opened must be the one checked.
	if ofi, err := f.Stat(); err != nil || !os.SameFile(fi, ofi) {
		return "", false
	}
	h := sha256.New()
	if n, err := io.Copy(h, io.LimitReader(f, maxOwnedCaddySize+1)); err != nil || n > maxOwnedCaddySize {
		return "", false
	}
	return hex.EncodeToString(h.Sum(nil)), true
}

// writeCaddySums writes the record for sums in root: a new 0600 file, synced, then renamed into place,
// so a reader never sees half a record and a symlink at the path is replaced, not written through.
func writeCaddySums(root *os.Root, sums []string, macKey []byte, owner *Owner) error {
	if len(sums) > maxSumsEntries {
		return errors.New("too many builds for one record")
	}
	var rnd [6]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmp := caddySumsRel + ".tmp." + hex.EncodeToString(rnd[:])
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(formatCaddySums(sums, macKey))
	if werr == nil {
		werr = f.Sync()
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil && owner != nil {
		werr = root.Lchown(tmp, owner.Uid, owner.Gid)
	}
	if werr == nil {
		werr = root.Rename(tmp, caddySumsRel)
	}
	if werr != nil {
		_ = root.Remove(tmp)
		return werr
	}
	if d, err := root.Open("bin"); err == nil {
		_ = d.Sync()  // the rename itself; not every filesystem can sync a directory
		_ = d.Close() // read-only directory handle: nothing to lose
	}
	return nil
}

// lockBinDir takes the exclusive lock on root's bin directory that every writer of the record holds
// across its read of the record, its write and the swap, so two installs (the service's and `mooring
// setup`'s) can't leave a build in place that only the other one's overwritten record listed.
func lockBinDir(ctx context.Context, root *os.Root) (unlock func(), err error) {
	d, err := root.Open("bin")
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(binLockWait)
	for {
		ok, err := tryLockDir(d)
		if err != nil {
			_ = d.Close() // best effort: the lock error is the one returned
			return nil, fmt.Errorf("edge: lock the bin directory: %w", err)
		}
		if ok {
			return func() { _ = d.Close() }, nil // closing the descriptor releases the lock
		}
		if time.Now().After(deadline) {
			_ = d.Close() // best effort: the timeout is the error returned
			return nil, errors.New("edge: another Caddy build install holds the bin directory's lock")
		}
		select {
		case <-ctx.Done():
			_ = d.Close() // best effort: the context's error is the one returned
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}
