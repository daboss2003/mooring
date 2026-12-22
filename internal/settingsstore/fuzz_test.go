package settingsstore

import (
	"bytes"
	"crypto/hmac"
	"testing"
)

// FuzzVerify feeds arbitrary columns and macs to the check a stored version goes through. It never
// panics; a mac is accepted only when it is the true mac of exactly those columns; and the true mac of
// one set of columns never verifies another set made by moving bytes across a field boundary or
// changing the id or the time.
func FuzzVerify(f *testing.F) {
	f.Add(int64(42), int64(1767225600), []byte("edge:\n  hsts: true\n"), "admin", SourceDashboard, "restored from version 12", []byte{})
	f.Add(int64(1), int64(0), []byte{}, "", "", "", make([]byte, 32))
	f.Add(int64(-1), int64(-1), []byte{0, 0, 0, 0, 0, 0, 0, 1}, "\x00", "\xff", "", bytes.Repeat([]byte{0xff}, 33))
	s := &Store{key: deriveKey(keyNew), prev: deriveKey(keyOld)}
	f.Fuzz(func(t *testing.T, id, created int64, doc []byte, actor, source, note string, mac []byte) {
		r := storedRow{id: id, doc: doc, actor: []byte(actor), source: []byte(source), note: []byte(note), created: created, mac: mac}
		truth := versionMAC(s.key, id, created, doc, []byte(actor), []byte(source), []byte(note))
		prevTruth := versionMAC(s.prev, id, created, doc, []byte(actor), []byte(source), []byte(note))
		if got, want := s.valid(&r), hmac.Equal(mac, truth) || hmac.Equal(mac, prevTruth); got != want {
			t.Fatalf("valid = %v for a mac whose truth is %v", got, want)
		}
		if (&Store{key: s.key}).valid(&r) != hmac.Equal(mac, truth) {
			t.Fatal("without a previous key a mac other than the current key's verified")
		}

		r.mac = truth
		if !s.valid(&r) {
			t.Fatal("the true mac does not verify")
		}
		r.created = float64(created)
		if s.valid(&r) {
			t.Fatal("a created_at that is not an integer verified")
		}
		r.created = created
		shifted := []storedRow{
			{id: id + 1, doc: doc, actor: r.actor, source: r.source, note: r.note, created: created, mac: truth},
			{id: id, doc: doc, actor: r.actor, source: r.source, note: r.note, created: created + 1, mac: truth},
			{id: id, doc: doc, actor: r.actor, source: r.note, note: r.source, created: created, mac: truth},
		}
		if n := len(doc); n > 0 {
			shifted = append(shifted, storedRow{id: id, doc: doc[:n-1], actor: append([]byte{doc[n-1]}, actor...), source: r.source, note: r.note, created: created, mac: truth})
		}
		if n := len(actor); n > 0 {
			shifted = append(shifted, storedRow{id: id, doc: append(append([]byte{}, doc...), actor[0]), actor: []byte(actor[1:]), source: r.source, note: r.note, created: created, mac: truth})
		}
		for i := range shifted {
			x := &shifted[i]
			same := x.id == id && x.created == created && bytes.Equal(x.doc, doc) && bytes.Equal(x.actor, r.actor) &&
				bytes.Equal(x.source, r.source) && bytes.Equal(x.note, r.note)
			if !same && s.valid(x) {
				t.Fatalf("the mac of one version verified changed columns (case %d)", i)
			}
		}
	})
}
