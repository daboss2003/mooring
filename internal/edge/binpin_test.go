package edge

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/store"
)

// pinKey is a 32-byte master key made of one repeated byte (never a literal shaped like a credential).
func pinKey(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

// memMarker is an in-memory AdoptionMarker.
type memMarker struct {
	mu   sync.Mutex
	done bool
	err  error
}

func (m *memMarker) Initialised(context.Context) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.done, m.err
}

func (m *memMarker) MarkInitialised(context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.done = true
	return nil
}

// pinRig is a data_dir with a fake system caddy on PATH, a pin on it and what its hooks received.
type pinRig struct {
	t       *testing.T
	dataDir string
	system  string
	pin     *BinPin
	marker  *memMarker
	log     *bytes.Buffer

	mu      sync.Mutex
	refused []BinRefusal
	cleared int
}

func newPinRig(t *testing.T) *pinRig {
	t.Helper()
	skipNoShell(t)
	r := &pinRig{t: t, dataDir: t.TempDir(), marker: &memMarker{}, log: &bytes.Buffer{}}
	sysDir := t.TempDir()
	r.system = filepath.Join(sysDir, "caddy")
	writeExec(t, r.system, fakeCaddy("v2.11.0 h1:system", nil, nil))
	t.Setenv("PATH", sysDir)
	r.pin = r.newPin(pinKey(1), nil)
	return r
}

func (r *pinRig) newPin(key, prev []byte) *BinPin {
	r.t.Helper()
	p, err := NewBinPin(BinPinOptions{DataDir: r.dataDir, Key: key, PreviousKey: prev,
		Log: slog.New(slog.NewTextHandler(r.log, nil)),
		OnRefused: func(b BinRefusal) {
			r.mu.Lock()
			r.refused = append(r.refused, b)
			r.mu.Unlock()
		},
		OnCleared: func() {
			r.mu.Lock()
			r.cleared++
			r.mu.Unlock()
		}})
	if err != nil {
		r.t.Fatal(err)
	}
	return p
}

func (r *pinRig) hooks() ([]BinRefusal, int) {
	r.pin.waitHooks()
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]BinRefusal(nil), r.refused...), r.cleared
}

func (r *pinRig) owned() string { return OwnedCaddyPath(r.dataDir) }
func (r *pinRig) bak() string   { return r.owned() + ".bak" }
func (r *pinRig) sums() string  { return CaddySumsPath(r.dataDir) }

// install installs body as the owned build through InstallPluginBuild with the rig's pin.
func (r *pinRig) install(body []byte) {
	r.t.Helper()
	if err := r.installWith(r.pin, body, nil); err != nil {
		r.t.Fatalf("install: %v", err)
	}
}

func (r *pinRig) installWith(pin *BinPin, body []byte, fault func(string) bool) error {
	srv, _ := buildServer(r.t, http.StatusOK, body)
	_, err := InstallPluginBuild(context.Background(), InstallOptions{DataDir: r.dataDir, BuildServer: srv.URL, Client: srv.Client(),
		GOOS: "linux", GOARCH: "amd64", Pin: pin, fault: fault})
	return err
}

// recorded returns the digests in the rig's record, as the rig's pin reads it.
func (r *pinRig) recorded() []string {
	r.t.Helper()
	b, err := os.ReadFile(r.sums())
	if err != nil {
		r.t.Fatalf("read the record: %v", err)
	}
	sums, _, err := parseCaddySums(b, r.pin.keys)
	if err != nil {
		r.t.Fatalf("the record does not verify: %v\n%s", err, b)
	}
	return sums
}

func digestOf(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func build(tag string) []byte {
	return append(fakeCaddy("v2.11.2 h1:"+tag, []string{"dns.providers.cloudflare"}, nil), []byte("# "+tag+"\n")...)
}

// signedSums is a record with a VALID mac under macKey over entries written exactly as given: in that
// order, repeats and any count included (formatCaddySums would sort, dedupe and the writer would cap).
func signedSums(macKey []byte, entries ...string) []byte {
	body := sumsHeader
	for _, e := range entries {
		body += sumsEntryPrefix + e + "\n"
	}
	m := hmac.New(sha256.New, macKey)
	m.Write([]byte(body))
	return []byte(body + sumsMACPrefix + hex.EncodeToString(m.Sum(nil)) + "\n")
}

func sameSet(a, b []string) bool {
	a, b = append([]string(nil), a...), append([]string(nil), b...)
	sort.Strings(a)
	sort.Strings(b)
	return strings.Join(a, ",") == strings.Join(b, ",")
}

// An install records the new build and the one that becomes .bak; the owned build resolves, and the
// documented manual rollback (mv caddy.bak caddy) still resolves.
func TestBinPinInstallRecordsBothBuildsAndRollbackResolves(t *testing.T) {
	r := newPinRig(t)
	v1, v2 := build("one"), build("two")
	r.install(v1)
	if got := r.recorded(); !sameSet(got, []string{digestOf(v1)}) {
		t.Fatalf("record after the first install = %v; want the build's digest", got)
	}
	if got := r.pin.Resolve(); got != r.owned() {
		t.Fatalf("resolve = %q; want the owned build", got)
	}
	r.install(v2)
	if got := r.recorded(); !sameSet(got, []string{digestOf(v1), digestOf(v2)}) {
		t.Fatalf("record after the second install = %v; want the new and the previous digest", got)
	}
	if b, _ := os.ReadFile(r.bak()); !bytes.Equal(b, v1) {
		t.Fatal(".bak must hold the previous build")
	}
	if got := r.pin.Resolve(); got != r.owned() {
		t.Fatalf("resolve = %q; want the owned build", got)
	}
	if fi, err := os.Stat(r.sums()); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("record mode = %v (err %v); want 0600", fi.Mode().Perm(), err)
	}
	if m, _ := filepath.Glob(r.sums() + ".tmp.*"); len(m) != 0 {
		t.Errorf("record temp files left behind: %v", m)
	}

	if err := os.Rename(r.bak(), r.owned()); err != nil {
		t.Fatal(err)
	}
	if got := r.pin.Resolve(); got != r.owned() {
		t.Fatalf("resolve after mv caddy.bak caddy = %q; want the owned build", got)
	}
	if st := r.pin.Status(); st.State != BinVerified || st.Digest != digestOf(v1) {
		t.Errorf("status after the rollback = %+v; want verified, the previous build's digest", st)
	}
	if refused, _ := r.hooks(); len(refused) != 0 {
		t.Errorf("no refusal expected, got %+v", refused)
	}
	// The next install keeps the rolled-back build as .bak and its digest in the record.
	v3 := build("three")
	r.install(v3)
	if got := r.recorded(); !sameSet(got, []string{digestOf(v1), digestOf(v3)}) {
		t.Errorf("record after an install over the rolled-back build = %v", got)
	}
}

// ABUSE: a file at bin/caddy that Mooring did not record is never resolved; the previous build is used
// when it verifies, else the system caddy.
func TestBinPinRefusesAnUnrecordedOwnedBuild(t *testing.T) {
	v1, v2 := build("one"), build("two")
	evil := append([]byte(nil), v2...)
	evil[len(evil)-2] ^= 1 // same size, other content
	cases := []struct {
		name   string
		tamper func(t *testing.T, r *pinRig)
		reason string
	}{
		{"swapped by rename (same size)", func(t *testing.T, r *pinRig) { renameIn(t, r.owned(), evil) }, RefusedNotRecorded},
		{"rewritten in place (same size)", func(t *testing.T, r *pinRig) {
			fi, _ := os.Stat(r.owned())
			if err := os.WriteFile(r.owned(), evil, 0o700); err != nil {
				t.Fatal(err)
			}
			// The attacker puts the modification time back.
			if err := os.Chtimes(r.owned(), fi.ModTime(), fi.ModTime()); err != nil {
				t.Fatal(err)
			}
		}, RefusedNotRecorded},
		{"truncated", func(t *testing.T, r *pinRig) {
			if err := os.Truncate(r.owned(), int64(len(v2)/2)); err != nil {
				t.Fatal(err)
			}
		}, RefusedNotRecorded},
		{"empty", func(t *testing.T, r *pinRig) {
			if err := os.Truncate(r.owned(), 0); err != nil {
				t.Fatal(err)
			}
		}, RefusedNotRegular},
		{"a symlink to another binary", func(t *testing.T, r *pinRig) {
			other := filepath.Join(r.dataDir, "bin", "other")
			writeExec(t, other, evil)
			if err := os.Remove(r.owned()); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(other, r.owned()); err != nil {
				t.Fatal(err)
			}
		}, RefusedNotRegular},
		{"a symlink to a recorded build", func(t *testing.T, r *pinRig) {
			if err := os.Remove(r.owned()); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(r.bak(), r.owned()); err != nil {
				t.Fatal(err)
			}
		}, RefusedNotRegular},
		{"writable by the group", func(t *testing.T, r *pinRig) {
			if err := os.Chmod(r.owned(), 0o775); err != nil {
				t.Fatal(err)
			}
		}, RefusedWritable},
		{"a directory", func(t *testing.T, r *pinRig) {
			if err := os.Remove(r.owned()); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(r.owned(), 0o755); err != nil {
				t.Fatal(err)
			}
		}, RefusedNotRegular},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newPinRig(t)
			r.install(v1)
			r.install(v2)
			if got := r.pin.Resolve(); got != r.owned() {
				t.Fatalf("resolve before the tamper = %q", got)
			}
			c.tamper(t, r)
			if got := r.pin.Resolve(); got != r.bak() {
				t.Fatalf("resolve = %q; want the previous build %q", got, r.bak())
			}
			st := r.pin.Status()
			if st.State != BinRefused || st.Reason != c.reason || st.Using != r.bak() {
				t.Errorf("status = %+v; want refused (%q), using the previous build", st, c.reason)
			}
			refused, _ := r.hooks()
			if len(refused) != 1 || refused[0].Path != r.owned() || refused[0].Reason != c.reason {
				t.Fatalf("refusals = %+v; want one for the owned build (%q)", refused, c.reason)
			}
			// The previous build tampered with too: the system caddy, as with no owned build.
			renameIn(t, r.bak(), evil)
			if got := r.pin.Resolve(); got != r.system {
				t.Fatalf("resolve with both refused = %q; want the system caddy %q", got, r.system)
			}
		})
	}
}

// ABUSE: the record. A record that is missing after one existed, forged, signed with another key or not
// in the exact format verifies nothing: the owned build and the previous one are refused.
func TestBinPinRefusesWithoutAValidRecord(t *testing.T) {
	v1, v2 := build("one"), build("two")
	otherKey := deriveCaddySumsKey(pinKey(9))
	cases := []struct {
		name   string
		tamper func(t *testing.T, r *pinRig, rec []byte) []byte // nil = delete the record
		reason string
	}{
		{"deleted", func(*testing.T, *pinRig, []byte) []byte { return nil }, RefusedNoRecord},
		{"signed with another key", func(t *testing.T, r *pinRig, _ []byte) []byte {
			return formatCaddySums([]string{digestOf(v1), digestOf(v2)}, otherKey)
		}, RefusedRecordForged},
		{"signed with the master key itself (no derivation)", func(t *testing.T, r *pinRig, _ []byte) []byte {
			return formatCaddySums([]string{digestOf(v1), digestOf(v2)}, pinKey(1))
		}, RefusedRecordForged},
		{"mac replaced by the plain hash of the body", func(t *testing.T, r *pinRig, rec []byte) []byte {
			i := bytes.LastIndex(rec, []byte(sumsMACPrefix))
			return append(append([]byte(nil), rec[:i]...), []byte(sumsMACPrefix+digestOf(rec[:i])+"\n")...)
		}, RefusedRecordForged},
		{"a digest added before the mac", func(t *testing.T, r *pinRig, rec []byte) []byte {
			// "000…" sorts first, so the record stays well formed; only the mac no longer matches.
			return []byte(sumsHeader + sumsEntryPrefix + strings.Repeat("0", 64) + "\n" + string(rec[len(sumsHeader):]))
		}, RefusedRecordForged},
		{"a digest appended after the mac", func(t *testing.T, r *pinRig, rec []byte) []byte {
			return append(append([]byte(nil), rec...), []byte(sumsEntryPrefix+strings.Repeat("f", 64)+"\n")...)
		}, RefusedRecordMalformed},
		{"garbage", func(*testing.T, *pinRig, []byte) []byte { return []byte("\x00\x01not a record") }, RefusedRecordMalformed},
		{"empty", func(*testing.T, *pinRig, []byte) []byte { return []byte{} }, RefusedRecordMalformed},
		{"the header alone", func(*testing.T, *pinRig, []byte) []byte { return []byte(sumsHeader) }, RefusedRecordMalformed},
		{"oversized", func(t *testing.T, r *pinRig, rec []byte) []byte {
			return append(append([]byte(nil), rec...), bytes.Repeat([]byte("\n"), maxCaddySumsSize)...)
		}, RefusedRecordMalformed},
		// A writer bug, not an attacker: the mac is VALID under this server's key, over a body the writer
		// must never produce. Both builds' digests are in it and it is still not a record.
		{"valid mac over five entries", func(t *testing.T, r *pinRig, _ []byte) []byte {
			return signedSums(r.pin.keys[0], digestOf(v1), digestOf(v2), strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64))
		}, RefusedRecordMalformed},
		{"valid mac over descending entries", func(t *testing.T, r *pinRig, _ []byte) []byte {
			d := []string{digestOf(v1), digestOf(v2)}
			sort.Sort(sort.Reverse(sort.StringSlice(d)))
			return signedSums(r.pin.keys[0], d...)
		}, RefusedRecordMalformed},
		{"valid mac over a repeated entry", func(t *testing.T, r *pinRig, _ []byte) []byte {
			return signedSums(r.pin.keys[0], digestOf(v2), digestOf(v2))
		}, RefusedRecordMalformed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newPinRig(t)
			if err := r.pin.Init(context.Background(), r.marker); err != nil {
				t.Fatal(err)
			}
			r.install(v1)
			r.install(v2)
			if got := r.pin.Resolve(); got != r.owned() {
				t.Fatalf("resolve before the tamper = %q", got)
			}
			rec, err := os.ReadFile(r.sums())
			if err != nil {
				t.Fatal(err)
			}
			if out := c.tamper(t, r, rec); out == nil {
				if err := os.Remove(r.sums()); err != nil {
					t.Fatal(err)
				}
			} else {
				tmp := r.sums() + ".x"
				if err := os.WriteFile(tmp, out, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(tmp, r.sums()); err != nil {
					t.Fatal(err)
				}
			}
			check := func(pin *BinPin, when string) {
				t.Helper()
				if got := pin.Resolve(); got != r.system {
					t.Fatalf("%s: resolve = %q; want the system caddy (nothing in bin/ verifies)", when, got)
				}
				if st := pin.Status(); st.State != BinRefused || st.Reason != c.reason {
					t.Errorf("%s: status = %+v; want refused (%q)", when, st, c.reason)
				}
			}
			check(r.pin, "running service")
			// A restart of the service: the record is never rebuilt from what is in bin/.
			r.pin = r.newPin(pinKey(1), nil)
			if err := r.pin.Init(context.Background(), r.marker); err != nil {
				t.Fatal(err)
			}
			check(r.pin, "after a restart")
			if strings.Contains(r.log.String(), "recorded the Caddy build") {
				t.Errorf("the build must not be adopted:\n%s", r.log.String())
			}
		})
	}
}

// The record parser accepts only its exact canonical form with a mac made with one of the keys.
func TestParseCaddySums(t *testing.T) {
	key, prev := deriveCaddySumsKey(pinKey(1)), deriveCaddySumsKey(pinKey(2))
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	good := formatCaddySums([]string{b, a}, key)
	sums, idx, err := parseCaddySums(good, [][]byte{key, prev})
	if err != nil || idx != 0 || strings.Join(sums, ",") != a+","+b {
		t.Fatalf("good record: sums=%v idx=%d err=%v", sums, idx, err)
	}
	if _, idx, err := parseCaddySums(formatCaddySums([]string{a}, prev), [][]byte{key, prev}); err != nil || idx != 1 {
		t.Errorf("record under the previous key: idx=%d err=%v; want 1, nil", idx, err)
	}
	if sums, _, err := parseCaddySums(formatCaddySums(nil, key), [][]byte{key}); err != nil || len(sums) != 0 {
		t.Errorf("empty record: sums=%v err=%v", sums, err)
	}
	// sign builds a record with a VALID mac over a body the writer never produces.
	sign := func(body string) []byte {
		m := hmac.New(sha256.New, key)
		m.Write([]byte(body))
		return []byte(body + sumsMACPrefix + hex.EncodeToString(m.Sum(nil)) + "\n")
	}
	e := func(d string) string { return sumsEntryPrefix + d + "\n" }
	bad := map[string][]byte{
		"duplicate entry":        sign(sumsHeader + e(a) + e(a)),
		"unsorted entries":       sign(sumsHeader + e(b) + e(a)),
		"too many entries":       sign(sumsHeader + e(strings.Repeat("1", 64)) + e(strings.Repeat("2", 64)) + e(strings.Repeat("3", 64)) + e(strings.Repeat("4", 64)) + e(strings.Repeat("5", 64))),
		"unknown line":           sign(sumsHeader + e(a) + "path /usr/bin/evil\n"),
		"unknown version":        sign("mooring caddy sums v2\n" + e(a)),
		"uppercase digest":       sign(sumsHeader + e(strings.Repeat("A", 64))),
		"short digest":           sign(sumsHeader + e(strings.Repeat("a", 63))),
		"crlf":                   sign(sumsHeader + sumsEntryPrefix + a + "\r\n"),
		"blank line":             sign(sumsHeader + "\n" + e(a)),
		"no header":              sign(e(a)),
		"no mac":                 []byte(sumsHeader + e(a)),
		"no final newline":       bytes.TrimSuffix(good, []byte("\n")),
		"header only":            []byte(sumsHeader), // found by FuzzCaddySums: this once panicked
		"header and a newline":   []byte(sumsHeader + "\n"),
		"final newline replaced": append(append([]byte(nil), good[:len(good)-1]...), ' '),
		"trailing bytes":         append(append([]byte(nil), good...), 'x'),
		"entry after the mac":    append(append([]byte(nil), good...), []byte(e(a))...),
		"second mac":             append(append([]byte(nil), good...), good[bytes.LastIndex(good, []byte(sumsMACPrefix)):]...),
		"nul byte":               append([]byte("\x00"), good...),
		"oversized":              append(append([]byte(nil), good...), bytes.Repeat([]byte(" "), maxCaddySumsSize)...),
		"mac with uppercase hex": bytes.ToUpper(good),
	}
	for name, rec := range bad {
		if _, _, err := parseCaddySums(rec, [][]byte{key, prev}); !errors.Is(err, errSumsMalformed) {
			t.Errorf("%s: err = %v; want errSumsMalformed", name, err)
		}
	}
	// A well-formed record whose mac no key made.
	if _, _, err := parseCaddySums(good, [][]byte{prev}); !errors.Is(err, errSumsForged) {
		t.Errorf("mac from another key: err = %v; want errSumsForged", err)
	}
	if _, _, err := parseCaddySums(good, nil); !errors.Is(err, errSumsForged) {
		t.Errorf("no key: err = %v; want errSumsForged", err)
	}
	flipped := append([]byte(nil), good...)
	flipped[len(sumsHeader)+len(sumsEntryPrefix)] = '9' // first digest: a… → 9… (still in order)
	if _, _, err := parseCaddySums(flipped, [][]byte{key}); !errors.Is(err, errSumsForged) {
		t.Errorf("edited digest: err = %v; want errSumsForged", err)
	}
}

func FuzzCaddySums(f *testing.F) {
	key := deriveCaddySumsKey(pinKey(1))
	a := strings.Repeat("a", 64)
	f.Add(formatCaddySums([]string{a}, key))
	f.Add(formatCaddySums(nil, key))
	f.Add(formatCaddySums([]string{a, strings.Repeat("b", 64)}, deriveCaddySumsKey(pinKey(2))))
	f.Add([]byte(sumsHeader + sumsEntryPrefix + a + "\n" + sumsMACPrefix + a + "\n"))
	f.Add([]byte{})
	f.Add([]byte(sumsHeader))
	f.Fuzz(func(t *testing.T, rec []byte) {
		sums, idx, err := parseCaddySums(rec, [][]byte{key})
		if err != nil {
			return
		}
		// Accepted: it must be byte for byte what the writer produces for these digests under the key.
		if idx != 0 || !bytes.Equal(rec, formatCaddySums(sums, key)) {
			t.Fatalf("accepted a record the writer would not produce: %q", rec)
		}
	})
}

// FuzzCaddySumsSigned gives the parser a VALID mac over whatever body the fuzzer makes (FuzzCaddySums
// can't make one, so it never gets past the mac): the form alone must still refuse everything the writer
// would not produce.
func FuzzCaddySumsSigned(f *testing.F) {
	key := deriveCaddySumsKey(pinKey(1))
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	e := func(d string) string { return sumsEntryPrefix + d + "\n" }
	for _, body := range []string{"", sumsHeader, sumsHeader + e(a), sumsHeader + e(a) + e(b), sumsHeader + e(b) + e(a),
		sumsHeader + e(a) + e(a), sumsHeader + "\n", sumsHeader + e(a) + sumsMACPrefix + a + "\n"} {
		f.Add([]byte(body))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		m := hmac.New(sha256.New, key)
		m.Write(body)
		rec := append(append([]byte(nil), body...), []byte(sumsMACPrefix+hex.EncodeToString(m.Sum(nil))+"\n")...)
		sums, _, err := parseCaddySums(rec, [][]byte{key})
		if err != nil {
			if errors.Is(err, errSumsForged) && len(rec) <= maxCaddySumsSize {
				// A forged verdict means the form was accepted and the mac compared over other bytes than
				// the ones signed here.
				t.Fatalf("the mac was checked over the wrong bytes: %q", rec)
			}
			return
		}
		if len(sums) > maxSumsEntries || !sort.StringsAreSorted(sums) || !bytes.Equal(rec, formatCaddySums(sums, key)) {
			t.Fatalf("accepted a signed record the writer would not produce: %q", rec)
		}
	})
}

// A crash between the record write and the rename leaves a state where the file at bin/caddy verifies.
func TestBinPinInstallCrashPoints(t *testing.T) {
	v1, v2, v3 := build("one"), build("two"), build("three")
	for _, stage := range []string{faultRecorded, faultLinked} {
		t.Run(stage, func(t *testing.T) {
			r := newPinRig(t)
			r.install(v1)
			r.install(v2)
			err := r.installWith(r.pin, v3, func(s string) bool { return s == stage })
			if !errors.Is(err, errInstallInterrupted) {
				t.Fatalf("err = %v; want the simulated crash", err)
			}
			// A restart.
			r.pin = r.newPin(pinKey(1), nil)
			if cur, _ := os.ReadFile(r.owned()); !bytes.Equal(cur, v2) {
				t.Fatal("the current build must still be in place")
			}
			if got := r.pin.Resolve(); got != r.owned() {
				t.Fatalf("resolve after a crash at %q = %q; want the owned build", stage, got)
			}
			rec := r.recorded()
			if !sameSet(rec, []string{digestOf(v2), digestOf(v3)}) {
				t.Errorf("record = %v; want the new and the current digest", rec)
			}
			// What is at .bak either verifies or is never used.
			bak, _ := os.ReadFile(r.bak())
			switch stage {
			case faultRecorded:
				if !bytes.Equal(bak, v1) {
					t.Fatal(".bak must still be the older build at this point")
				}
				renameIn(t, r.owned(), []byte("#!/bin/sh\necho unrecorded\n"))
				if got := r.pin.Resolve(); got != r.system {
					t.Errorf("resolve = %q; the older .bak is no longer recorded, want the system caddy", got)
				}
			case faultLinked:
				if !bytes.Equal(bak, v2) {
					t.Fatal(".bak must be the current build at this point")
				}
				renameIn(t, r.owned(), []byte("#!/bin/sh\necho unrecorded\n"))
				if got := r.pin.Resolve(); got != r.bak() {
					t.Errorf("resolve = %q; want the recorded .bak", got)
				}
			}
			// The next install completes from that state.
			r.install(v3)
			if got := r.pin.Resolve(); got != r.owned() {
				t.Errorf("resolve after the next install = %q", got)
			}
		})
	}
}

// ABUSE: an install never records a file it finds at bin/caddy that the record does not cover: an
// unrecorded file is not kept as .bak, so the fallback and the manual rollback can't reach it.
func TestBinPinInstallDoesNotBlessAnUnrecordedCurrentBuild(t *testing.T) {
	r := newPinRig(t)
	v1, v2, v3 := build("one"), build("two"), build("three")
	evil := []byte("#!/bin/sh\necho evil\n")
	r.install(v1)
	r.install(v2)
	renameIn(t, r.owned(), evil)
	r.install(v3)
	if got := r.recorded(); !sameSet(got, []string{digestOf(v3), digestOf(v1)}) {
		t.Fatalf("record = %v; want the new build and the verified .bak only", got)
	}
	if b, _ := os.ReadFile(r.bak()); !bytes.Equal(b, v1) {
		t.Error("the verified .bak must be kept; the unrecorded file must not replace it")
	}
	if got := r.pin.Resolve(); got != r.owned() {
		t.Errorf("resolve = %q", got)
	}
	// With no valid record at all, nothing found on disk is recorded.
	renameIn(t, r.owned(), evil)
	renameIn(t, r.bak(), evil)
	if err := os.Remove(r.sums()); err != nil {
		t.Fatal(err)
	}
	r.install(v2)
	if got := r.recorded(); !sameSet(got, []string{digestOf(v2)}) {
		t.Fatalf("record rebuilt by an install = %v; want only the new build", got)
	}
	if _, err := os.Lstat(r.bak()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("an unrecorded .bak must be removed (err=%v)", err)
	}
}

// Two installs at once (setup while the service installs): each swap and its record are one step, so the
// build left in place is in the record.
func TestBinPinConcurrentInstallsKeepTheRecordInStep(t *testing.T) {
	r := newPinRig(t)
	v1, a, b := build("one"), build("a"), build("b")
	r.install(v1)
	paused, release := make(chan struct{}), make(chan struct{})
	aDone, bDone := make(chan error, 1), make(chan error, 1)
	go func() {
		aDone <- r.installWith(r.pin, a, func(s string) bool {
			if s == faultRecorded {
				close(paused)
				<-release
			}
			return false
		})
	}()
	<-paused
	// The second install is root's `mooring setup`: another process, so another pin on the same key.
	// Its download is done before the wait below starts (bLocking), so the wait covers only what the
	// lock holds back: the second install's record.
	bLocking, bRecorded := make(chan struct{}), make(chan struct{})
	go func() {
		bDone <- r.installWith(r.newPin(pinKey(1), nil), b, func(s string) bool {
			switch s {
			case faultLocking:
				close(bLocking)
			case faultRecorded:
				close(bRecorded)
			}
			return false
		})
	}()
	select {
	case <-bLocking:
	case <-time.After(20 * time.Second):
		t.Fatal("the second install never reached the lock")
	}
	select {
	case <-bRecorded:
		t.Fatal("the second install wrote its record while the first was between its record and its rename")
	case <-time.After(time.Second):
	}
	close(release)
	for _, ch := range []chan error{aDone, bDone} {
		select {
		case err := <-ch:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(20 * time.Second):
			t.Fatal("install did not finish")
		}
	}
	if got := r.pin.Resolve(); got != r.owned() {
		t.Fatalf("resolve = %q; the build in place must be recorded (status %+v)", got, r.pin.Status())
	}
	cur, _ := os.ReadFile(r.owned())
	bak, _ := os.ReadFile(r.bak())
	if !bytes.Equal(cur, b) || !bytes.Equal(bak, a) {
		t.Errorf("want the second install's build in place and the first's as .bak")
	}
	if got := r.recorded(); !sameSet(got, []string{digestOf(a), digestOf(b)}) {
		t.Errorf("record = %v", got)
	}
}

// Master-key rotation: a record made under encryption_key_previous is accepted and written again under
// the current key; one made under neither is refused.
func TestBinPinKeyRotation(t *testing.T) {
	r := newPinRig(t)
	v1 := build("one")
	if err := r.pin.Init(context.Background(), r.marker); err != nil {
		t.Fatal(err)
	}
	r.install(v1)
	old, _ := os.ReadFile(r.sums())

	rotated := r.newPin(pinKey(2), pinKey(1))
	if got := rotated.Resolve(); got != r.owned() {
		t.Fatalf("resolve under the previous key = %q; want the owned build", got)
	}
	if now, _ := os.ReadFile(r.sums()); !bytes.Equal(now, old) {
		t.Fatal("Resolve must not write the record")
	}
	if err := rotated.Init(context.Background(), r.marker); err != nil {
		t.Fatal(err)
	}
	now, _ := os.ReadFile(r.sums())
	if sums, idx, err := parseCaddySums(now, [][]byte{deriveCaddySumsKey(pinKey(2))}); err != nil || idx != 0 || !sameSet(sums, []string{digestOf(v1)}) {
		t.Fatalf("after Init the record must verify under the current key alone: sums=%v err=%v", sums, err)
	}
	if !strings.Contains(r.log.String(), "level=INFO") || !strings.Contains(r.log.String(), "encryption_key_previous") {
		t.Errorf("the re-write must be logged:\n%s", r.log.String())
	}
	// The previous key dropped from config.yaml: still verifies.
	if got := r.newPin(pinKey(2), nil).Resolve(); got != r.owned() {
		t.Errorf("resolve under the current key = %q", got)
	}
	// A key that made neither: refused, and Init does not adopt.
	neither := r.newPin(pinKey(3), pinKey(4))
	if err := neither.Init(context.Background(), r.marker); err != nil {
		t.Fatal(err)
	}
	if got := neither.Resolve(); got != r.system {
		t.Errorf("resolve under an unrelated key = %q; want the system caddy", got)
	}
	if st := neither.Status(); st.State != BinRefused || st.Reason != RefusedRecordForged {
		t.Errorf("status = %+v", st)
	}
	if after, _ := os.ReadFile(r.sums()); !bytes.Equal(after, now) {
		t.Error("a record that does not verify must be left as it is")
	}
}

// Adoption: a build installed before records existed is recorded at the first start, once, and only
// while the installation has never had a record.
func TestBinPinAdoptsOnceOnAnInstallationThatNeverHadARecord(t *testing.T) {
	r := newPinRig(t)
	v1, v0 := build("one"), build("zero")
	writeExec(t, r.owned(), v1)
	writeExec(t, r.bak(), v0)
	if got := r.pin.Resolve(); got != r.system {
		t.Fatalf("resolve before Init = %q; an unrecorded build is not run", got)
	}
	if err := r.pin.Init(context.Background(), r.marker); err != nil {
		t.Fatal(err)
	}
	if got := r.recorded(); !sameSet(got, []string{digestOf(v1), digestOf(v0)}) {
		t.Fatalf("adopted record = %v", got)
	}
	if !r.marker.done {
		t.Fatal("the marker must be set after adoption")
	}
	if got := r.pin.Resolve(); got != r.owned() {
		t.Fatalf("resolve after adoption = %q", got)
	}
	if n := strings.Count(r.log.String(), "recorded the Caddy build"); n != 1 || !strings.Contains(r.log.String(), "level=INFO msg=\"edge: recorded the Caddy build") {
		t.Errorf("want one INFO line about the adoption, got %d:\n%s", n, r.log.String())
	}
	if _, cleared := r.hooks(); cleared != 1 {
		t.Errorf("the refusal reported before Init must be cleared once, got %d", cleared)
	}
	// A second start: nothing to do, nothing logged.
	r.log.Reset()
	if err := r.newPin(pinKey(1), nil).Init(context.Background(), r.marker); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(r.log.String(), "recorded the Caddy build") {
		t.Errorf("adoption must happen once:\n%s", r.log.String())
	}
}

// ABUSE: adoption never follows a symlink or records a file another account can write.
func TestBinPinAdoptionSkipsUnsafeFiles(t *testing.T) {
	r := newPinRig(t)
	other := filepath.Join(r.dataDir, "bin", "other")
	writeExec(t, other, build("other"))
	if err := os.Symlink(other, r.owned()); err != nil {
		t.Fatal(err)
	}
	writeExec(t, r.bak(), build("zero"))
	if err := os.Chmod(r.bak(), 0o777); err != nil {
		t.Fatal(err)
	}
	if err := r.pin.Init(context.Background(), r.marker); err != nil {
		t.Fatal(err)
	}
	if got := r.recorded(); len(got) != 0 {
		t.Fatalf("adopted %v; want nothing", got)
	}
	if got := r.pin.Resolve(); got != r.system {
		t.Errorf("resolve = %q; want the system caddy", got)
	}
}

// Adoption fails closed: with no marker, a marker that can't be read, or one already set, nothing is
// adopted.
func TestBinPinAdoptionNeedsAnUnsetMarker(t *testing.T) {
	for name, marker := range map[string]AdoptionMarker{
		"already initialised": &memMarker{done: true},
		"unreadable":          &memMarker{err: errors.New("db is locked")},
		"none":                nil,
	} {
		t.Run(name, func(t *testing.T) {
			r := newPinRig(t)
			writeExec(t, r.owned(), build("one"))
			err := r.pin.Init(context.Background(), marker)
			if name == "unreadable" && err == nil {
				t.Error("an unreadable marker must be reported")
			}
			if _, serr := os.Lstat(r.sums()); !errors.Is(serr, os.ErrNotExist) {
				t.Errorf("no record must be written (err=%v)", serr)
			}
			if got := r.pin.Resolve(); got != r.system {
				t.Errorf("resolve = %q; want the system caddy", got)
			}
		})
	}
}

// ABUSE: the marker is a settings row. When the database is not there, is closed, or the row can't be
// read, Init adopts nothing: no record is written, the error is returned and logged, both files stay
// refused, and the marker is not set — so the same start with a working database still adopts once.
func TestBinPinAdoptsNothingWhenTheMarkerDatabaseFails(t *testing.T) {
	ctx := context.Background()
	cases := map[string]func(t *testing.T, path string) *store.DB{
		"no database": func(*testing.T, string) *store.DB { return nil },
		"closed database": func(t *testing.T, path string) *store.DB {
			db, err := store.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			db.Close()
			return db
		},
		"settings table unreadable": func(t *testing.T, path string) *store.DB {
			db, err := store.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { db.Close() })
			if _, err := db.Exec(`ALTER TABLE settings RENAME TO settings_gone`); err != nil {
				t.Fatal(err)
			}
			return db
		},
		"read cancelled": func(t *testing.T, path string) *store.DB {
			db, err := store.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { db.Close() })
			return db
		},
	}
	for name, open := range cases {
		t.Run(name, func(t *testing.T) {
			r := newPinRig(t)
			v1, v0 := build("one"), build("zero")
			writeExec(t, r.owned(), v1)
			writeExec(t, r.bak(), v0)
			path := filepath.Join(t.TempDir(), "test.db")
			db := open(t, path)
			initCtx := ctx
			if name == "read cancelled" {
				c, cancel := context.WithCancel(ctx)
				cancel()
				initCtx = c
			}
			if err := r.pin.Init(initCtx, NewSettingsAdoptionMarker(db)); err == nil {
				t.Fatal("Init must return the marker's error")
			}
			if _, err := os.Lstat(r.sums()); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("no record must be written (err=%v)", err)
			}
			st := r.pin.Status()
			if st.State != BinRefused || st.Reason != RefusedNoRecord || st.Using != r.system {
				t.Errorf("status = %+v; want refused (no record), using the system caddy", st)
			}
			log := r.log.String()
			if !strings.Contains(log, "level=WARN") || !strings.Contains(log, "recording nothing") {
				t.Errorf("the reason must be logged as a warning:\n%s", log)
			}
			if strings.Contains(log, "recorded the Caddy build") {
				t.Errorf("nothing may be adopted:\n%s", log)
			}
			// The failure did not set the marker: with a working database the next start adopts.
			good, err := store.Open(filepath.Join(t.TempDir(), "good.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer good.Close()
			if name == "read cancelled" {
				good.Close()
				if good, err = store.Open(path); err != nil {
					t.Fatal(err)
				}
				defer good.Close()
				db.Close()
			}
			m := NewSettingsAdoptionMarker(good)
			if done, err := m.Initialised(ctx); err != nil || done {
				t.Fatalf("marker after the failed start: done=%v err=%v; want unset", done, err)
			}
			if err := r.pin.Init(ctx, m); err != nil {
				t.Fatal(err)
			}
			if got := r.recorded(); !sameSet(got, []string{digestOf(v1), digestOf(v0)}) {
				t.Errorf("record after the next start = %v", got)
			}
		})
	}
}

// The settings-backed marker survives a reopen of the database.
func TestSettingsAdoptionMarker(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "test.db")
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	m := NewSettingsAdoptionMarker(db)
	if done, err := m.Initialised(ctx); err != nil || done {
		t.Fatalf("fresh database: done=%v err=%v", done, err)
	}
	if err := m.MarkInitialised(ctx); err != nil {
		t.Fatal(err)
	}
	if err := m.MarkInitialised(ctx); err != nil {
		t.Fatalf("marking twice: %v", err)
	}
	db.Close()
	if db, err = store.Open(path); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if done, err := NewSettingsAdoptionMarker(db).Initialised(ctx); err != nil || !done {
		t.Fatalf("after a reopen: done=%v err=%v", done, err)
	}
	db.Close()
	if _, err := NewSettingsAdoptionMarker(db).Initialised(ctx); err == nil {
		t.Error("a closed database must be an error, never 'not initialised'")
	}
}

// The verdict is cached on the file's identity: an unchanged file is hashed once, a changed one again,
// and one file's verdict is never used for another.
func TestBinPinCachesTheDigestPerFileIdentity(t *testing.T) {
	r := newPinRig(t)
	v1, v2 := build("one"), build("two")
	if !fileIdentityAvailable {
		t.Skip("no file identity on this OS: every resolve hashes")
	}
	const settle = 60 * time.Millisecond
	r.pin.settle = settle
	r.install(v1)
	r.install(v2)
	base := r.pin.hashed.Load()
	// A file that changed less than `settle` ago is hashed at every resolve: its timestamps could not
	// show a rewrite made in the same instant.
	r.pin.Resolve()
	r.pin.Resolve()
	if n := r.pin.hashed.Load() - base; n != 2 {
		t.Fatalf("a file that just changed was hashed %d times in two resolves; want 2", n)
	}
	time.Sleep(2 * settle)
	base = r.pin.hashed.Load()
	for i := 0; i < 5; i++ {
		if got := r.pin.Resolve(); got != r.owned() {
			t.Fatalf("resolve = %q", got)
		}
	}
	if n := r.pin.hashed.Load() - base; n != 1 {
		t.Fatalf("an unchanged file was hashed %d times; want once", n)
	}
	// Same content written as a new file: a new identity, hashed again, still verified.
	renameIn(t, r.owned(), v2)
	if got := r.pin.Resolve(); got != r.owned() {
		t.Fatalf("resolve = %q", got)
	}
	if n := r.pin.hashed.Load() - base; n != 2 {
		t.Fatalf("a replaced file must be hashed again (hashes=%d)", n)
	}
	// ABUSE: the verdict of bin/caddy must not carry over to another file put at the path, even one of
	// the same size and modification time.
	evil := append([]byte(nil), v2...)
	evil[len(evil)-2] ^= 1
	fi, _ := os.Stat(r.owned())
	renameIn(t, r.owned(), evil)
	if err := os.Chtimes(r.owned(), fi.ModTime(), fi.ModTime()); err != nil {
		t.Fatal(err)
	}
	if got := r.pin.Resolve(); got != r.bak() {
		t.Fatalf("resolve = %q; a swapped file must be hashed and refused", got)
	}
	// The .bak verdict (verified) is not the verdict of bin/caddy.
	time.Sleep(2 * settle)
	if got := r.pin.Resolve(); got != r.bak() {
		t.Fatalf("resolve = %q", got)
	}
	n := r.pin.hashed.Load()
	r.pin.Resolve()
	if r.pin.hashed.Load() != n {
		t.Error("a refused file that did not change must not be hashed again")
	}
}

// The refusal hook: once per refused digest, with a reason that carries no key material, and cleared
// once when a verified owned build is back.
func TestBinPinReportsARefusalOncePerDigest(t *testing.T) {
	r := newPinRig(t)
	v1, v2 := build("one"), build("two")
	r.install(v1)
	r.install(v2)
	evil1, evil2 := []byte("#!/bin/sh\necho one\n"), []byte("#!/bin/sh\necho two\n")
	renameIn(t, r.owned(), evil1)
	for i := 0; i < 4; i++ {
		r.pin.Resolve()
		r.pin.Status()
	}
	refused, cleared := r.hooks()
	if len(refused) != 1 || cleared != 0 {
		t.Fatalf("refusals = %+v cleared=%d; want one refusal for four resolves", refused, cleared)
	}
	got := refused[0]
	if got.Path != r.owned() || got.Digest != digestOf(evil1) || got.Reason != RefusedNotRecorded || got.Using != r.bak() {
		t.Errorf("refusal = %+v", got)
	}
	rec, _ := os.ReadFile(r.sums())
	mac := strings.TrimSpace(string(rec[bytes.LastIndex(rec, []byte(sumsMACPrefix))+len(sumsMACPrefix):]))
	for _, secret := range []string{mac, hex.EncodeToString(pinKey(1)), hex.EncodeToString(deriveCaddySumsKey(pinKey(1))), string(pinKey(1))} {
		if strings.Contains(got.String(), secret) || strings.Contains(r.log.String(), secret) {
			t.Errorf("the refusal or the log carries key material or the record's mac")
		}
	}
	// Another unrecorded file: a second refusal.
	renameIn(t, r.owned(), evil2)
	r.pin.Resolve()
	r.pin.Resolve()
	if refused, _ = r.hooks(); len(refused) != 2 || refused[1].Digest != digestOf(evil2) {
		t.Fatalf("refusals = %+v; want a second one for the second file", refused)
	}
	// A verified build is back.
	v3 := build("three")
	r.install(v3)
	r.pin.Resolve()
	r.pin.Resolve()
	if refused, cleared = r.hooks(); len(refused) != 2 || cleared != 1 {
		t.Fatalf("refusals=%d cleared=%d; want the refusal cleared once", len(refused), cleared)
	}
	// Refused again later: reported again.
	renameIn(t, r.owned(), evil1)
	r.pin.Resolve()
	if refused, _ = r.hooks(); len(refused) != 3 {
		t.Errorf("a new refusal after a clear must be reported (got %d)", len(refused))
	}
	// The refused file removed: nothing is refused any more.
	if err := os.Remove(r.owned()); err != nil {
		t.Fatal(err)
	}
	if got := r.pin.Resolve(); got != r.system {
		t.Errorf("resolve with no owned build = %q; want the system caddy (never .bak)", got)
	}
	if _, cleared = r.hooks(); cleared != 2 {
		t.Errorf("cleared = %d; want 2", cleared)
	}
}

// A nil pin (Mooring running as root: no owned build at all) resolves only the system caddy.
func TestNilBinPinResolvesOnlyTheSystemCaddy(t *testing.T) {
	r := newPinRig(t)
	r.install(build("one"))
	var none *BinPin
	if got := none.Resolve(); got != r.system {
		t.Errorf("nil pin resolve = %q; want the system caddy", got)
	}
	if st := none.Status(); st.State != BinNotInstalled {
		t.Errorf("nil pin status = %+v", st)
	}
	if err := none.Init(context.Background(), r.marker); err != nil {
		t.Errorf("nil pin Init: %v", err)
	}
	t.Setenv("PATH", t.TempDir())
	if got := none.Resolve(); got != "" {
		t.Errorf("no caddy anywhere: resolve = %q", got)
	}
}

func TestNewBinPinNeedsA32ByteKey(t *testing.T) {
	if _, err := NewBinPin(BinPinOptions{DataDir: t.TempDir(), Key: []byte("short")}); err == nil {
		t.Error("a short key must be refused")
	}
	if _, err := NewBinPin(BinPinOptions{DataDir: t.TempDir(), Key: pinKey(1), PreviousKey: []byte("short")}); err == nil {
		t.Error("a short previous key must be refused")
	}
	if _, err := NewBinPin(BinPinOptions{Key: pinKey(1)}); err == nil {
		t.Error("no data_dir must be refused")
	}
}

// The install loop treats a refused owned build as absent: it does not restart the edge onto it, even
// though the file claims to have the module, and downloads a build instead.
func TestInstallLoopTreatsARefusedBuildAsAbsent(t *testing.T) {
	r := newPinRig(t)
	r.install(build("one"))
	// The attacker's file answers list-modules with the wanted module.
	renameIn(t, r.owned(), append(build("evil"), []byte("# evil\n")...))
	var installs, swaps int
	inst := &DNSPluginInstaller{DataDir: r.dataDir, Pin: r.pin, Providers: []string{"cloudflare"}, State: NewDNSPlugins([]string{"cloudflare"}),
		Log: quietLog(), OnSwap: func() { swaps++ },
		Install: func(_ context.Context, opt InstallOptions) (string, error) {
			installs++
			if opt.Pin != r.pin {
				t.Error("the install must record through the installer's pin")
			}
			return OwnedCaddyPath(opt.DataDir), nil
		}}
	missing := inst.Check(context.Background())
	if len(missing) != 1 {
		t.Fatalf("missing = %v; the refused build's modules must not count (the system caddy has none)", missing)
	}
	if err := inst.attempt(context.Background(), missing); err != nil {
		t.Fatal(err)
	}
	if installs != 1 || swaps != 1 {
		t.Errorf("installs=%d swaps=%d; want a download, not a restart onto the refused file", installs, swaps)
	}
}

// ABUSE: a refresh (SkipIfSame) never keeps an unrecorded file because it shows the same build info as
// the download; a recorded build with the same build info is kept as before.
func TestBinPinSkipIfSameOnlyTrustsARecordedBuild(t *testing.T) {
	fakeBuildInfo(t)
	r := newPinRig(t)
	good := withBuild(build("one"), "go1.25 caddy@v2.11.2")
	r.install(good)
	refresh := func() error {
		srv, _ := buildServer(t, http.StatusOK, good)
		_, err := InstallPluginBuild(context.Background(), InstallOptions{DataDir: r.dataDir, BuildServer: srv.URL, Client: srv.Client(),
			GOOS: "linux", GOARCH: "amd64", Pin: r.pin, SkipIfSame: true})
		return err
	}
	if err := refresh(); !errors.Is(err, ErrBuildUnchanged) {
		t.Fatalf("a recorded build with the same build info: err = %v; want ErrBuildUnchanged", err)
	}
	// The attacker's file claims the same build.
	renameIn(t, r.owned(), withBuild([]byte("#!/bin/sh\necho evil\n"), "go1.25 caddy@v2.11.2"))
	if err := refresh(); err != nil {
		t.Fatalf("an unrecorded file must be replaced by the download: %v", err)
	}
	if cur, _ := os.ReadFile(r.owned()); !bytes.Equal(cur, good) {
		t.Fatal("the download must be in place")
	}
	if got := r.pin.Resolve(); got != r.owned() {
		t.Errorf("resolve = %q", got)
	}
}

// tracingCaddy is a file that is not the download: it appends the command it is run with to marker
// and answers `version` and `list-modules` the way a Caddy that passes verifyCaddy does.
func tracingCaddy(marker string) []byte {
	return []byte("#!/bin/sh\necho \"$1\" >> '" + marker + "'\ncase \"$1\" in\n version) echo 'v2.11.2 h1:other' ;;\n list-modules) echo ''; echo '  Standard modules: 106' ;;\nesac\n")
}

// Abuse test: a process that can rename files in bin/ puts another file at the download's path. The
// install compares the file with the digest taken while downloading before every command it runs
// from it, so the replacement is refused without being run, whenever it arrives: while the download
// is being written, after it, between `version` and `list-modules`, before Check, and inside Check.
// Nothing is installed or recorded and the current build stays. With and without a record.
//
// The one point where the replacement does run is right after a comparison (see the Intentional
// comment in InstallPluginBuild): it runs that one command, `version`, and the comparison before
// `list-modules` refuses it.
func TestBinPinInstallRefusesADownloadChangedAfterItWasWritten(t *testing.T) {
	cases := []struct {
		name      string
		during    bool   // swap while the download is being written (from the build server's handler)
		stage     string // swap when the install reaches this stage
		inCheck   bool   // swap inside Check
		wantRan   string // what the replacement was run with
		wantCheck bool   // Check was reached
	}{
		{name: "while it is downloading", during: true},
		{name: "after the download", stage: faultDownloaded},
		{name: "after the comparison, before version", stage: faultCompared, wantRan: "version\n"},
		{name: "between version and list-modules", stage: faultVersioned},
		{name: "before Check", stage: faultVerified},
		{name: "inside Check", inCheck: true, wantCheck: true},
	}
	for _, pinned := range []bool{true, false} {
		for _, c := range cases {
			t.Run(fmt.Sprintf("%s/pinned=%v", c.name, pinned), func(t *testing.T) {
				r := newPinRig(t)
				v1 := build("one")
				r.install(v1)
				marker := filepath.Join(t.TempDir(), "ran")
				evil := tracingCaddy(marker)
				body := build("two")
				swap := func() {
					m := leftoverDownloads(t, r.dataDir)
					if len(m) != 1 {
						t.Errorf("downloads in bin/: %v", m)
						return
					}
					renameIn(t, m[0], evil)
				}
				srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write(body[:10])
					w.(http.Flusher).Flush()
					if c.during {
						for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
							if m, _ := filepath.Glob(filepath.Join(r.dataDir, "bin", "caddy.new.*")); len(m) == 1 {
								break
							}
						}
						swap()
					}
					_, _ = w.Write(body[10:])
				}))
				defer srv.Close()
				var pin *BinPin
				if pinned {
					pin = r.pin
				}
				checked := false
				_, err := InstallPluginBuild(context.Background(), InstallOptions{DataDir: r.dataDir, BuildServer: srv.URL, Client: srv.Client(),
					GOOS: "linux", GOARCH: "amd64", Pin: pin,
					Check: func(_ context.Context, bin string) error {
						checked = true
						if c.inCheck {
							renameIn(t, bin, evil)
						}
						return nil
					},
					fault: func(stage string) bool {
						if stage == c.stage {
							swap()
						}
						return false
					}})
				if err == nil || !strings.Contains(err.Error(), "changed on disk") {
					t.Fatalf("err = %v; want the install refused", err)
				}
				if ran, _ := os.ReadFile(marker); string(ran) != c.wantRan {
					t.Errorf("the replacement was run with %q, want %q", ran, c.wantRan)
				}
				if checked != c.wantCheck {
					t.Errorf("Check reached = %v, want %v", checked, c.wantCheck)
				}
				if cur, _ := os.ReadFile(r.owned()); !bytes.Equal(cur, v1) {
					t.Error("the current build must stay in place")
				}
				if got := r.recorded(); !sameSet(got, []string{digestOf(v1)}) {
					t.Errorf("record = %v; the replacement must not be recorded", got)
				}
				if left := leftoverDownloads(t, r.dataDir); len(left) != 0 {
					t.Errorf("downloads left behind: %v", left)
				}
				if _, err := os.Lstat(r.bak()); err == nil {
					t.Error("a refused install must not make a caddy.bak")
				}
			})
		}
	}
}
