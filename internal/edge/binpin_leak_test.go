package edge

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"sort"
	"testing"
)

// newLeakPin is a pin under key that knows leaked only as a key declared leaked; it becomes the rig's
// pin (hooks).
func (r *pinRig) newLeakPin(key, leaked []byte) *BinPin {
	r.t.Helper()
	p, err := NewBinPin(BinPinOptions{DataDir: r.dataDir, Key: key, LeakedKey: leaked,
		Log: slog.New(slog.NewTextHandler(r.log, nil)),
		OnRefused: func(b BinRefusal) {
			r.mu.Lock()
			r.refused = append(r.refused, b)
			r.mu.Unlock()
		}})
	if err != nil {
		r.t.Fatal(err)
	}
	r.pin = p
	return p
}

// writeSums writes a record of digests made with master key k.
func (r *pinRig) writeSums(k []byte, digests ...string) []byte {
	r.t.Helper()
	d := append([]string(nil), digests...)
	sort.Strings(d)
	b := signedSums(deriveCaddySumsKey(k), d...)
	if err := os.WriteFile(r.sums(), b, 0o600); err != nil {
		r.t.Fatal(err)
	}
	return b
}

// ABUSE: a record made with a key declared leaked (LeakedKey) is refused, and the refusal names the
// leak; the key never makes a record verify, nothing in bin/ runs and Init writes nothing. A record
// made with a third key is RefusedRecordForged, as without LeakedKey; one made with the current key
// verifies.
func TestBinPinLeakedKeyOnlyNamesTheRefusal(t *testing.T) {
	r := newPinRig(t)
	cur, leaked, other := pinKey(2), pinKey(1), pinKey(3)
	v1, v0 := build("one"), build("zero")
	writeExec(t, r.owned(), v1)
	writeExec(t, r.bak(), v0)

	rec := r.writeSums(leaked, digestOf(v1), digestOf(v0))
	pin := r.newLeakPin(cur, leaked)
	st := pin.Status()
	if st.State != BinRefused || st.Reason != RefusedRecordLeakedKey || st.Digest != digestOf(v1) || st.Using != r.system {
		t.Fatalf("record made with the leaked key: status = %+v; want refused (%q), the system caddy", st, RefusedRecordLeakedKey)
	}
	if got := pin.Resolve(); got != r.system {
		t.Fatalf("resolve = %q; nothing in bin/ may run, want the system caddy", got)
	}
	if err := pin.Init(context.Background(), r.marker); err != nil {
		t.Fatal(err)
	}
	if now, _ := os.ReadFile(r.sums()); !bytes.Equal(now, rec) {
		t.Fatal("Init must not write a record made with a key declared leaked again")
	}
	if st := pin.Status(); st.State != BinRefused || st.Reason != RefusedRecordLeakedKey {
		t.Fatalf("after Init: %+v", st)
	}
	refused, _ := r.hooks()
	if len(refused) != 1 || refused[0].Reason != RefusedRecordLeakedKey || refused[0].Using != r.system {
		t.Fatalf("refusals = %+v; want one naming the leaked key", refused)
	}

	// Made with neither key: forged, as before.
	r.writeSums(other, digestOf(v1))
	if st := r.newLeakPin(cur, leaked).Status(); st.State != BinRefused || st.Reason != RefusedRecordForged {
		t.Errorf("record made with a third key: %+v; want %q", st, RefusedRecordForged)
	}
	// Made with the current key: verified.
	r.writeSums(cur, digestOf(v1))
	if st := r.newLeakPin(cur, leaked).Status(); st.State != BinVerified || st.Using != r.owned() {
		t.Errorf("record made with the current key: %+v; want the owned build", st)
	}
	// Without LeakedKey the leaked record is forged, as before.
	r.writeSums(leaked, digestOf(v1))
	if st := r.newPin(cur, nil).Status(); st.Reason != RefusedRecordForged {
		t.Errorf("no LeakedKey: %+v; want %q", st, RefusedRecordForged)
	}
}

// An install through a pin whose record was made with the leaked key records only the download under the
// current key: the build at bin/caddy, listed only in that record, is not kept as caddy.bak.
func TestBinPinInstallAfterALeakRecordsOnlyTheDownload(t *testing.T) {
	r := newPinRig(t) // pinKey(1) is the key declared leaked below
	r.install(build("one"))
	r.install(build("two"))
	if _, err := os.Lstat(r.bak()); err != nil {
		t.Fatalf("fixture: no caddy.bak: %v", err)
	}
	pin := r.newLeakPin(pinKey(2), pinKey(1))
	fresh := build("fresh")
	if err := r.installWith(pin, fresh, nil); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(r.sums())
	if err != nil {
		t.Fatal(err)
	}
	sums, idx, err := parseCaddySums(b, [][]byte{deriveCaddySumsKey(pinKey(2))})
	if err != nil || idx != 0 || !sameSet(sums, []string{digestOf(fresh)}) {
		t.Fatalf("record after the install: sums=%v err=%v; want only the download, under the current key", sums, err)
	}
	if _, err := os.Lstat(r.bak()); !os.IsNotExist(err) {
		t.Errorf("caddy.bak kept (err=%v); the leaked record's builds are not trusted", err)
	}
	if st := pin.Status(); st.State != BinVerified || st.Digest != digestOf(fresh) {
		t.Errorf("status = %+v; want the download verified", st)
	}
}

func TestNewBinPinNeedsA32ByteLeakedKey(t *testing.T) {
	if _, err := NewBinPin(BinPinOptions{DataDir: t.TempDir(), Key: pinKey(1), LeakedKey: []byte("short")}); err == nil {
		t.Error("a leaked key that isn't 32 bytes must be refused")
	}
	if _, err := NewBinPin(BinPinOptions{DataDir: t.TempDir(), Key: pinKey(1), LeakedKey: pinKey(2)}); err != nil {
		t.Error(err)
	}
}
