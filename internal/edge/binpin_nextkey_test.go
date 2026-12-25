package edge

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

// newNextPin is a pin under key whose NextKey answers next() and counts its calls; it becomes the rig's
// pin (hooks).
func (r *pinRig) newNextPin(key, leaked []byte, next func() []byte, calls *atomic.Int32) *BinPin {
	r.t.Helper()
	p, err := NewBinPin(BinPinOptions{DataDir: r.dataDir, Key: key, LeakedKey: leaked,
		NextKey: func() []byte { calls.Add(1); return next() },
		Log:     slog.New(slog.NewTextHandler(r.log, nil)),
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

// ABUSE: a record made with the key the next restart uses (NextKey: config.yaml's encryption_key, which
// `mooring setup` just recorded a build under) is still refused: nothing in bin/ runs, Init writes
// nothing, an install through the pin is refused and leaves the record. Only the reason and the log
// level differ from a forged record: one INFO line, no WARN.
func TestBinPinNextKeyOnlyNamesTheRefusal(t *testing.T) {
	r := newPinRig(t)
	cur, next := pinKey(1), pinKey(2)
	v1, v0 := build("one"), build("zero")
	writeExec(t, r.owned(), v1)
	writeExec(t, r.bak(), v0)
	rec := r.writeSums(next, digestOf(v1), digestOf(v0))

	var calls atomic.Int32
	pin := r.newNextPin(cur, nil, func() []byte { return next }, &calls)
	for i := 0; i < 3; i++ {
		st := pin.Status()
		if st.State != BinRefused || st.Reason != RefusedRecordNextKey || st.Digest != digestOf(v1) || st.Using != r.system {
			t.Fatalf("record made with the next key: status = %+v; want refused (%q), the system caddy", st, RefusedRecordNextKey)
		}
	}
	if got := pin.Resolve(); got != r.system {
		t.Fatalf("resolve = %q; nothing in bin/ may run before the restart, want the system caddy", got)
	}
	refused, _ := r.hooks()
	if len(refused) != 1 || refused[0].Reason != RefusedRecordNextKey {
		t.Fatalf("refusals = %+v; want one, with the next-key reason", refused)
	}
	logs := r.log.String()
	if n := strings.Count(logs, "recorded under the encryption_key the next restart uses"); n != 1 || !strings.Contains(logs, "level=INFO") {
		t.Errorf("want ONE info line naming the next key (got %d):\n%s", n, logs)
	}
	if strings.Contains(logs, "level=WARN") {
		t.Errorf("a build recorded for the next restart is not a warning:\n%s", logs)
	}

	r.log.Reset()
	if err := pin.Init(context.Background(), r.marker); err != nil {
		t.Fatal(err)
	}
	if now, _ := os.ReadFile(r.sums()); !bytes.Equal(now, rec) {
		t.Fatal("Init must not write a record made with the next key")
	}
	if logs := r.log.String(); strings.Contains(logs, "level=WARN") || !strings.Contains(logs, "the next restart uses") {
		t.Errorf("Init: want an info line, no warning:\n%s", logs)
	}

	if err := r.installWith(pin, build("fresh"), nil); err == nil || !strings.Contains(err.Error(), "the next restart uses") {
		t.Fatalf("install while the record is the next key's: err = %v; want it refused", err)
	}
	if now, _ := os.ReadFile(r.sums()); !bytes.Equal(now, rec) {
		t.Fatal("an install must not replace a record made with the next key")
	}
	if b, _ := os.ReadFile(r.owned()); !bytes.Equal(b, v1) {
		t.Fatal("an install must not replace the build recorded under the next key")
	}

	// After the restart the next key is the key: the same files verify.
	if st := r.newPin(next, nil).Status(); st.State != BinVerified || st.Using != r.owned() {
		t.Errorf("under the next key: %+v; want the owned build", st)
	}
}

// NextKey is asked only when no trusted key verifies the record, never makes one verify, and loses to
// LeakedKey; a key it gives that is not 32 bytes, or under which the record does not verify, leaves the
// record forged.
func TestBinPinNextKeyOrder(t *testing.T) {
	r := newPinRig(t)
	cur, next, leaked, other := pinKey(1), pinKey(2), pinKey(3), pinKey(4)
	v1 := build("one")
	writeExec(t, r.owned(), v1)

	var calls atomic.Int32
	r.writeSums(cur, digestOf(v1))
	if st := r.newNextPin(cur, nil, func() []byte { return next }, &calls).Status(); st.State != BinVerified {
		t.Fatalf("record made with the current key: %+v", st)
	}
	if n := calls.Load(); n != 0 {
		t.Errorf("NextKey asked %d times for a record that verifies", n)
	}

	r.writeSums(leaked, digestOf(v1))
	if st := r.newNextPin(cur, leaked, func() []byte { return leaked }, &calls).Status(); st.Reason != RefusedRecordLeakedKey {
		t.Errorf("record made with a key declared leaked that config.yaml holds again: %+v; want %q", st, RefusedRecordLeakedKey)
	}

	// A record made with what NextKey gives when that is no key: nil (made with the empty key) or not 32
	// bytes. Anyone can make such a record.
	for name, give := range map[string][]byte{"none": nil, "short": []byte("short")} {
		r.writeSums(give, digestOf(v1))
		if st := r.newNextPin(cur, nil, func() []byte { return give }, &calls).Status(); st.State != BinRefused || st.Reason != RefusedRecordForged {
			t.Errorf("NextKey %s: %+v; want %q", name, st, RefusedRecordForged)
		}
	}
	r.writeSums(next, digestOf(v1))
	if st := r.newNextPin(cur, nil, func() []byte { return other }, &calls).Status(); st.State != BinRefused || st.Reason != RefusedRecordForged {
		t.Errorf("NextKey gives another key: %+v; want %q", st, RefusedRecordForged)
	}
	r.writeSums(other, digestOf(v1))
	if st := r.newNextPin(cur, nil, func() []byte { return next }, &calls).Status(); st.Reason != RefusedRecordForged {
		t.Errorf("record made with a third key: %+v; want %q", st, RefusedRecordForged)
	}
}

// RecordRefusal says why the record does not verify, reading the record alone: no build is hashed and no
// hook runs.
func TestBinPinRecordRefusal(t *testing.T) {
	r := newPinRig(t)
	cur, leaked, other := pinKey(1), pinKey(2), pinKey(3)
	v1 := build("one")
	writeExec(t, r.owned(), v1)
	var calls atomic.Int32
	next := func() []byte { return other }
	for _, tc := range []struct {
		name string
		key  []byte // the record's key; nil: no record
		want string
	}{
		{"no record", nil, RefusedNoRecord},
		{"current key", cur, ""},
		{"key declared leaked", leaked, RefusedRecordLeakedKey},
		{"next key", other, RefusedRecordNextKey},
		{"another key", pinKey(4), RefusedRecordForged},
	} {
		_ = os.Remove(r.sums())
		if tc.key != nil {
			r.writeSums(tc.key, digestOf(v1))
		}
		pin := r.newNextPin(cur, leaked, next, &calls)
		if got := pin.RecordRefusal(); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
		if refused, _ := r.hooks(); len(refused) != 0 || pin.hashed.Load() != 0 {
			t.Errorf("%s: hooks %v, files hashed %d; want none", tc.name, refused, pin.hashed.Load())
		}
	}
	if (*BinPin)(nil).RecordRefusal() != "" {
		t.Error("a nil pin has no record to refuse")
	}
	if err := os.WriteFile(r.sums(), []byte("not a record\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := r.newPin(cur, nil).RecordRefusal(); got != RefusedRecordMalformed {
		t.Errorf("malformed: %q", got)
	}
}
