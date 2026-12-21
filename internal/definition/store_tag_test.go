package definition

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
)

const (
	tagShaA = "0123456789abcdef0123456789abcdef01234567"
	tagShaB = "89abcdef0123456789abcdef0123456789abcdef"
)

// The two tag forms, as bytes: values worked out outside this package (SHA-256 of the label, 0x00
// and the key; HMAC-SHA256 of the message) for testStore's key. The first two are what every
// released version wrote and must never change: a store that computes another value refuses every
// row written before redirect_http took effect.
func TestStoreRowTagKnownAnswers(t *testing.T) {
	s, _ := testStore(t)
	yaml := []byte("apiVersion: mooring/v1\nkind: App\n")
	for _, c := range []struct {
		name   string
		got    []byte
		want   string
		legacy bool
		commit string
	}{
		{"released form, no commit: HMAC(k1, yaml)", s.rowMAC(yaml, ""), "be858b44d4fdd6946f409e5658c1b00c80fa3055da2d9f77fac98889570c828c", true, ""},
		{"released form, commit: HMAC(k1, yaml 00 commit)", s.rowMAC(yaml, tagShaA), "7a6d182ffe21350f7f3100e4b80bc8854b3e520d9d9c630319ea44ecc2e0e86b", true, tagShaA},
		{"new form, no commit: HMAC(k2, len64be(yaml) yaml)", s.rowMACMeant(yaml, ""), "a199d52047fed31bccd4902657596c4aae10dc9922b5bf4fa036d65233d3c473", false, ""},
		{"new form, commit: HMAC(k2, len64be(yaml) yaml commit)", s.rowMACMeant(yaml, tagShaA), "259762c175b9a18634fbd0da201a45c2f4b7644375ce23ab467c412525061f45", false, tagShaA},
	} {
		if hex.EncodeToString(c.got) != c.want {
			t.Errorf("%s = %x, want %s", c.name, c.got, c.want)
		}
		want, _ := hex.DecodeString(c.want)
		if legacy, ok := s.verifyRow(yaml, want, c.commit); !ok || legacy != c.legacy {
			t.Errorf("%s: verifyRow = legacy %v, ok %v", c.name, legacy, ok)
		}
	}
	if bytes.Equal(s.key, s.meantKey) {
		t.Error("the two forms must not share a key")
	}
}

// Abuse test: no row can be presented as another. For honest rows of both forms (two YAMLs, one a
// prefix of the other; no commit and two commits), every tag is checked against every presentation
// a DB writer can make from honest material without the key: each honest (yaml, commit) pair, every
// way of cutting any form's message (the released one, the new one, the label-suffixed one this
// release first used, and plain yaml+commit) into a yaml column and a commit_sha column, and forged
// commit values. A tag verifies for exactly its own (yaml, commit), and only as the form it was
// made in.
func TestStoreRowTagFormsCannotBeConfused(t *testing.T) {
	s, _ := testStore(t)
	yamls := [][]byte{[]byte("a: 1\n"), []byte("a: 1\nb: 2\n")}
	commits := []string{"", tagShaA, tagShaB}
	type row struct {
		yaml   []byte
		commit string
		legacy bool
		tag    []byte
	}
	type presented struct {
		yaml   []byte
		commit string
	}
	var rows []row
	var ps []presented
	cut := func(msg []byte) {
		for i := 0; i <= len(msg); i++ {
			ps = append(ps, presented{msg[:i], string(msg[i:])})
			if i < len(msg) && msg[i] == 0 {
				ps = append(ps, presented{msg[:i], string(msg[i+1:])})
			}
		}
	}
	const label = "redirect_http/v1"
	for _, y := range yamls {
		for _, c := range commits {
			rows = append(rows, row{y, c, true, s.rowMAC(y, c)}, row{y, c, false, s.rowMACMeant(y, c)})
			ps = append(ps, presented{y, c})
			cut([]byte(string(y) + c))
			cut([]byte(string(y) + "\x00" + c))
			cut([]byte(string(y) + "\x00" + c + "\x00" + label))
			cut(append(binary.BigEndian.AppendUint64(nil, uint64(len(y))), string(y)+c...))
			for _, forged := range []string{
				"\x00" + label, c + "\x00" + label, "\x00" + c, c + "\x00", strings.ToUpper(tagShaA), tagShaA[:7], tagShaA[:39],
				tagShaA + "0", tagShaA + tagShaB[:24], " " + tagShaA, tagShaA + "\n", "g" + tagShaA[1:], label,
			} {
				ps = append(ps, presented{y, forged})
			}
		}
	}
	accepted := 0
	for _, r := range rows {
		for _, p := range ps {
			legacy, ok := s.verifyRow(p.yaml, r.tag, p.commit)
			same := bytes.Equal(p.yaml, r.yaml) && p.commit == r.commit
			if ok != same || (ok && legacy != r.legacy) {
				t.Fatalf("tag of (yaml %q, commit %q, legacy %v) presented with (yaml %q, commit %q): ok %v, legacy %v",
					r.yaml, r.commit, r.legacy, p.yaml, p.commit, ok, legacy)
			}
			if ok {
				accepted++
			}
		}
	}
	if accepted < len(rows) {
		t.Fatalf("%d presentations accepted for %d rows: the honest rows must verify", accepted, len(rows))
	}
}

// tagReaders runs every reader that verifies a row and returns what each said.
func tagReaders(s *Store, slug string, id int64) map[string]error {
	ctx := context.Background()
	out := map[string]error{}
	_, out["Current"] = s.Current(slug)
	_, out["Version"] = s.Version(slug, id)
	_, out["CommitForVersion"] = s.CommitForVersion(slug, id)
	_, err := s.CurrentAll(ctx)
	if err != nil && strings.Contains(err.Error(), ErrTampered.Error()) {
		err = ErrTampered
	}
	out["CurrentAll"] = err
	_, bad, err := s.CurrentEach(ctx)
	if err == nil {
		err = bad[slug]
	}
	out["CurrentEach"] = err
	return out
}

// Abuse test: a DB writer edits only commit_sha of a row saved by this release with
// redirect_http: false. Whatever the new value, the row is refused by every reader: it is never read
// as a row from before redirect_http took effect (which would drop the false and redirect), and its
// commit is never handed out as verified. Restoring the column makes the row readable again.
func TestStoreRowCommitEditedIsTampered(t *testing.T) {
	for _, saved := range []string{"", tagShaA} {
		s, db := testStore(t)
		d, err := Parse([]byte(routeDef("redirect_http: false")))
		if err != nil {
			t.Fatal(err)
		}
		id, err := s.SaveCanonical(context.Background(), d, "dashboard: scaling web", saved)
		if err != nil {
			t.Fatal(err)
		}
		for _, forged := range []string{
			"\x00redirect_http/v1", saved + "\x00redirect_http/v1", "\x00", "redirect_http/v1", tagShaB, strings.ToUpper(tagShaB), tagShaB[:12], tagShaB + "\x00", "x",
		} {
			if _, err := db.Exec(`UPDATE definition_versions SET commit_sha=? WHERE id=?`, forged, id); err != nil {
				t.Fatal(err)
			}
			for reader, err := range tagReaders(s, "shop", id) {
				if err != ErrTampered {
					t.Errorf("saved commit %q, commit_sha set to %q: %s = %v, want ErrTampered", saved, forged, reader, err)
				}
			}
		}
		if _, err := db.Exec(`UPDATE definition_versions SET commit_sha=? WHERE id=?`, saved, id); err != nil {
			t.Fatal(err)
		}
		got, err := s.Version("shop", id)
		if err != nil || got.Spec.Edge.Routes[0].RedirectsHTTP() {
			t.Fatalf("the untouched row must read back with redirect_http: false (err %v)", err)
		}
	}
}

// A commit is "" or 40 lower-case hex characters. Any other value is refused when saving (no row is
// written) and when reading — also when the row's tag is a true tag over that value, in either form,
// so the rule does not rest on the tag forms alone.
func TestStoreRowCommitShape(t *testing.T) {
	s, db := testStore(t)
	ctx := context.Background()
	canon := legacyCanonical(t)
	d, err := ParseStored([]byte(canon))
	if err != nil {
		t.Fatal(err)
	}
	stored, err := Canonical(d)
	if err != nil {
		t.Fatal(err)
	}
	bad := []string{
		strings.ToUpper(tagShaA), tagShaA[:7], tagShaA[:39], tagShaA + "0", tagShaA + tagShaB[:24], " " + tagShaA, tagShaA + "\n",
		"g" + tagShaA[1:], "\x00redirect_http/v1", tagShaA[:20] + "\x00" + tagShaA[21:], "HEAD", "main",
	}
	for _, commit := range bad {
		if _, err := s.SaveCanonical(ctx, d, "git deploy: x", commit); err == nil {
			t.Errorf("SaveCanonical accepted commit %q", commit)
		}
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM definition_versions`).Scan(&n); err != nil || n != 0 {
			t.Fatalf("commit %q: %d rows written (%v)", commit, n, err)
		}
		for form, tag := range map[string][]byte{"released": s.rowMAC(stored, commit), "new": s.rowMACMeant(stored, commit)} {
			res, err := db.Exec(`INSERT INTO definition_versions(slug, yaml, hmac, note, commit_sha, created_at) VALUES('shop',?,?,?,?, unixepoch())`,
				string(stored), tag, "git deploy: x", commit)
			if err != nil {
				t.Fatal(err)
			}
			id, _ := res.LastInsertId()
			for reader, err := range tagReaders(s, "shop", id) {
				if err != ErrTampered {
					t.Errorf("commit %q with a true %s-form tag: %s = %v, want ErrTampered", commit, form, reader, err)
				}
			}
			if _, err := db.Exec(`DELETE FROM definition_versions WHERE id=?`, id); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Both accepted shapes save and read back, with the commit handed out as saved.
	for _, commit := range []string{"", tagShaA} {
		id, err := s.SaveCanonical(ctx, d, "git deploy: x", commit)
		if err != nil {
			t.Fatalf("commit %q: %v", commit, err)
		}
		if got, err := s.CommitForVersion("shop", id); err != nil || got != commit {
			t.Errorf("CommitForVersion = %q, %v; want %q", got, err, commit)
		}
	}
	if _, err := s.CommitForVersion("shop", 1<<40); err != sql.ErrNoRows {
		t.Errorf("unknown version: %v", err)
	}
}

// A YAML column with a NUL byte is refused whatever its tag: the released form's message for
// (yaml, commit) is yaml, 0x00, commit, which is also the message of (yaml 0x00 commit, no commit).
func TestStoreRowYAMLWithNULRefused(t *testing.T) {
	s, _ := testStore(t)
	yaml := []byte("a: 1\n")
	spliced := []byte("a: 1\n\x00" + tagShaA)
	if !bytes.Equal(s.rowMAC(yaml, tagShaA), s.rowMAC(spliced, "")) {
		t.Fatal("the released form no longer has the property this test is about")
	}
	if _, ok := s.verifyRow(yaml, s.rowMAC(yaml, tagShaA), tagShaA); !ok {
		t.Fatal("the honest row must verify")
	}
	for form, tag := range map[string][]byte{"released": s.rowMAC(spliced, ""), "new": s.rowMACMeant(spliced, "")} {
		if _, ok := s.verifyRow(spliced, tag, ""); ok {
			t.Errorf("a YAML with a NUL byte verified under the %s form", form)
		}
	}
}
