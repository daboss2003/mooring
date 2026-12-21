package envstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/secret"
)

// jsonSize is what entries take in the store, worked out here from the stored shape (not with the
// package's own size code).
func jsonSize(t *testing.T, es []Entry) int {
	t.Helper()
	js := make([]entryJSON, 0, len(es))
	for _, e := range es {
		js = append(js, entryJSON{Key: e.Key, Value: e.Value.Reveal(), Secret: e.Secret, Enc: e.Enc})
	}
	sort.Slice(js, func(i, j int) bool { return js[i].Key < js[j].Key })
	b, err := json.Marshal(js)
	if err != nil {
		t.Fatal(err)
	}
	return len(b)
}

// fillTo is extra plus one literal FILL whose value brings the stored size to exactly n bytes.
func fillTo(t *testing.T, n int, extra ...Entry) []Entry {
	t.Helper()
	es := append(append([]Entry{}, extra...), ent("FILL", "", false))
	es[len(es)-1].Value = secret.New(strings.Repeat("a", n-jsonSize(t, es)))
	if got := jsonSize(t, es); got != n {
		t.Fatalf("fillTo: %d bytes, want %d", got, n)
	}
	return es
}

// storedPlain decrypts the project's latest version and returns its plaintext length: the stored size,
// measured without the package's size code.
func storedPlain(t *testing.T, st *Store, project string) int {
	t.Helper()
	var blob []byte
	if err := st.db.QueryRow(`SELECT blob_enc FROM env_blobs WHERE project = ? ORDER BY version DESC LIMIT 1`, project).Scan(&blob); err != nil {
		t.Fatal(err)
	}
	pt, err := st.cipher.Open(blob)
	if err != nil {
		t.Fatal(err)
	}
	return len(pt)
}

// putRaw writes a version the way an earlier Mooring with no size limit did: straight into the table.
func putRaw(t *testing.T, st *Store, project string, es []Entry) int {
	t.Helper()
	js := make([]entryJSON, 0, len(es))
	for _, e := range es {
		js = append(js, entryJSON{Key: e.Key, Value: e.Value.Reveal(), Secret: e.Secret, Enc: e.Enc})
	}
	sort.Slice(js, func(i, j int) bool { return js[i].Key < js[j].Key })
	pt, err := json.Marshal(js)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := st.cipher.Seal(pt)
	if err != nil {
		t.Fatal(err)
	}
	var cur int
	if err := st.db.QueryRow(`SELECT COALESCE(MAX(version),0) FROM env_blobs WHERE project = ?`, project).Scan(&cur); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`INSERT INTO env_blobs(project, version, created_at, actor, blob_enc) VALUES(?, ?, 0, 'old', ?)`, project, cur+1, blob); err != nil {
		t.Fatal(err)
	}
	return cur + 1
}

const capMsg = "the app's environment would take 16.1 MiB in Mooring's store, more than the 16 MiB it keeps per app (env values and secrets together); remove variables or secrets the app no longer uses"

// A save of exactly MaxBytes is stored; one byte more is refused with a plain message and writes nothing.
func TestSaveRefusesMoreThanMaxBytes(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	if MaxBytes != 16<<20 {
		t.Fatalf("MaxBytes = %d, the owner's limit is 16 MiB", MaxBytes)
	}
	if _, err := st.Save(ctx, "at", fillTo(t, MaxBytes, ent("API_KEY", "x", true)), "op"); err != nil {
		t.Fatalf("a save of exactly %d bytes must be stored: %v", MaxBytes, err)
	}
	if got := storedPlain(t, st, "at"); got != MaxBytes {
		t.Fatalf("stored %d bytes, want %d", got, MaxBytes)
	}
	_, err := st.Save(ctx, "over", fillTo(t, MaxBytes+1, ent("API_KEY", "x", true)), "op")
	if !errors.Is(err, ErrTooLarge) || err.Error() != capMsg {
		t.Fatalf("a save of %d bytes = %v, want ErrTooLarge %q", MaxBytes+1, err, capMsg)
	}
	if vs, _ := st.Versions("over"); len(vs) != 0 {
		t.Fatalf("a refused save wrote %d version(s)", len(vs))
	}
	// Growing a store that is at the limit is refused the same way.
	if _, err := st.Save(ctx, "at", fillTo(t, MaxBytes+1, ent("API_KEY", "x", true)), "op"); !errors.Is(err, ErrTooLarge) || err.Error() != capMsg {
		t.Fatalf("growing a store at the limit = %v, want %q", err, capMsg)
	}
}

const overMsg = "the app's environment takes 17.0 MiB in Mooring's store, more than the 16 MiB it keeps per app (it was saved before that limit existed), and this change would make it larger; only changes that make it smaller are saved: remove variables or secrets the app no longer uses"

// A store saved over the limit by an earlier Mooring stays readable; a save that doesn't grow it (a
// delete, an equal-size change, a rollback to a smaller version) works; anything that grows it is refused.
func TestOversizedStoreStaysReadableAndShrinks(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	big := fillTo(t, MaxBytes+1<<20, ent("KEEP", "1", false), ent("DROP", "secret-value", true))
	putRaw(t, st, "app", big)

	cur, v, err := st.Current("app")
	if err != nil || v != 1 || len(cur) != 3 {
		t.Fatalf("an oversized store must stay readable: v=%d n=%d err=%v", v, len(cur), err)
	}
	if r, err := st.Render("app"); err != nil || r["KEEP"] != "1" {
		t.Fatalf("render of an oversized store: %v %v", r["KEEP"], err)
	}
	// Delete one entry: smaller, still over the limit, saved.
	var smaller []Entry
	for _, e := range cur {
		if e.Key != "DROP" {
			smaller = append(smaller, e)
		}
	}
	if _, err := st.Save(ctx, "app", smaller, "op"); err != nil {
		t.Fatalf("a delete from an oversized store must be saved: %v", err)
	}
	// The same size again (a value replaced by one of equal length): saved.
	same := append([]Entry{}, smaller...)
	for i := range same {
		if same[i].Key == "KEEP" {
			same[i].Value = secret.New("2")
		}
	}
	if _, err := st.Save(ctx, "app", same, "op"); err != nil {
		t.Fatalf("an equal-size change to an oversized store must be saved: %v", err)
	}
	// One byte more: refused, nothing written.
	grown := append([]Entry{}, same...)
	for i := range grown {
		if grown[i].Key == "KEEP" {
			grown[i].Value = secret.New("22")
		}
	}
	vs, _ := st.Versions("app")
	if _, err := st.Save(ctx, "app", grown, "op"); !errors.Is(err, ErrTooLarge) || err.Error() != overMsg {
		t.Fatalf("growing an oversized store = %v, want %q", err, overMsg)
	}
	if after, _ := st.Versions("app"); len(after) != len(vs) {
		t.Fatal("a refused save wrote a version")
	}
	// Back to v1 (larger than the current version): refused. To v2 (same size as v3): saved.
	if _, err := st.Rollback(ctx, "app", 1, "op", nil); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("a rollback that grows an oversized store = %v, want ErrTooLarge", err)
	}
	if _, err := st.Rollback(ctx, "app", 2, "op", nil); err != nil {
		t.Fatalf("a rollback that doesn't grow the store must be saved: %v", err)
	}
}

const (
	readMsg         = "the app's environment takes 1.1 MiB in Mooring's store, more than the 1 MiB Mooring reads (it was saved before the 16 MiB limit existed); roll the environment back to an earlier, smaller version on the app's Env page, or delete the app"
	rollbackReadMsg = "version 2 of the app's environment takes 1.1 MiB in Mooring's store, more than the 1 MiB Mooring reads; roll back to a smaller version"
)

// A store too large to read safely is refused before its value is loaded or decrypted, by every read;
// the version list, a rollback to a smaller version, a fresh save and the app delete all still work.
func TestStoreOverTheReadLimitIsNeverDecrypted(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	old := maxReadBytes
	maxReadBytes = 1 << 20
	t.Cleanup(func() { maxReadBytes = old })

	putRaw(t, st, "app", []Entry{ent("OLD", "x", false)})
	putRaw(t, st, "app", fillTo(t, 1<<20+1))
	putRaw(t, st, "app", fillTo(t, 1<<20)) // v3: exactly the read limit
	if _, _, err := st.Current("app"); err != nil {
		t.Fatalf("a store of exactly the read limit must be read: %v", err)
	}
	if _, err := st.Rollback(ctx, "app", 2, "op", nil); !errors.Is(err, ErrTooLarge) || err.Error() != rollbackReadMsg {
		t.Fatalf("a rollback to a version over the read limit = %v, want %q", err, rollbackReadMsg)
	}
	putRaw(t, st, "app", fillTo(t, 1<<20+1)) // v4: the current version, over the read limit

	before := st.Decrypts()
	runtime.GC()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	_, _, err := st.Current("app")
	runtime.ReadMemStats(&m1)
	if !errors.Is(err, ErrTooLarge) || err.Error() != readMsg {
		t.Fatalf("Current = %v, want %q", err, readMsg)
	}
	// The 1 MiB value is not even loaded: far less than that is allocated.
	if n := m1.TotalAlloc - m0.TotalAlloc; n > 256<<10 {
		t.Fatalf("a refused read allocated %d bytes: the version was loaded", n)
	}
	if _, err := st.Render("app"); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("Render = %v", err)
	}
	if _, _, err := st.Reveal("app", "OLD"); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("Reveal = %v", err)
	}
	if _, _, err := st.Get("app", "OLD"); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("Get = %v", err)
	}
	if n := st.Decrypts() - before; n != 0 {
		t.Fatalf("a store over the read limit was decrypted %d time(s)", n)
	}
	if size, err := st.Size("app"); err != nil || size != 1<<20+1 {
		t.Fatalf("Size = %d, %v; want %d", size, err, 1<<20+1)
	}
	if vs, err := st.Versions("app"); err != nil || len(vs) != 4 {
		t.Fatalf("Versions = %d, %v", len(vs), err)
	}
	if _, err := st.Rollback(ctx, "app", 1, "op", nil); err != nil {
		t.Fatalf("a rollback to a small version must work: %v", err)
	}
	if v, ok, err := st.Reveal("app", "OLD"); err != nil || !ok || v != "x" {
		t.Fatalf("after the rollback: %q %v %v", v, ok, err)
	}
	putRaw(t, st, "app", fillTo(t, 1<<20+1))
	if _, err := st.Save(ctx, "app", []Entry{ent("NEW", "y", false)}, "op"); err != nil {
		t.Fatalf("a smaller save over an unreadable version must work: %v", err)
	}
	if err := st.DeleteApp(ctx, "app"); err != nil {
		t.Fatal(err)
	}
}

// The default read limit is twice the write limit: every store Mooring writes now can be read.
func TestReadLimitCoversEveryWritableStore(t *testing.T) {
	if maxReadBytes != 2*MaxBytes {
		t.Fatalf("maxReadBytes = %d, want %d", maxReadBytes, 2*MaxBytes)
	}
}

func TestSealOverheadIsWhatTheCipherAdds(t *testing.T) {
	st := newStore(t)
	for _, n := range []int{0, 1, 1000, 1 << 16} {
		blob, err := st.cipher.Seal(make([]byte, n))
		if err != nil {
			t.Fatal(err)
		}
		if len(blob)-n != sealOverhead {
			t.Fatalf("Seal adds %d bytes, sealOverhead = %d", len(blob)-n, sealOverhead)
		}
	}
}

// Size is the stored size of the current version, escaping included, and 0 with no version.
func TestSizeIsTheStoredSize(t *testing.T) {
	st := newStore(t)
	if n, err := st.Size("none"); err != nil || n != 0 {
		t.Fatalf("Size of no store = %d, %v", n, err)
	}
	es := []Entry{ent("HTML", "<a href=\"x\">&amp;</a>", false), ent("UNI", "héllo \t wörld", true), {Key: "K", Value: secret.New("QUJD"), Secret: true, Enc: "b64"}}
	if _, err := st.Save(context.Background(), "p", es, "op"); err != nil {
		t.Fatal(err)
	}
	n, err := st.Size("p")
	if err != nil || n != storedPlain(t, st, "p") || n != jsonSize(t, es) {
		t.Fatalf("Size = %d, %v; stored %d", n, err, storedPlain(t, st, "p"))
	}
}

// Growth works out the stored size of plain entries before they exist, exactly.
func TestGrowthMatchesTheStoredSize(t *testing.T) {
	const plain = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=_-"
	rnd := rand.New(rand.NewSource(1))
	word := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = plain[rnd.Intn(len(plain))]
		}
		return string(b)
	}
	for round := 0; round < 200; round++ {
		var cur []Entry
		for i := rnd.Intn(4); i > 0; i-- {
			cur = append(cur, ent(fmt.Sprintf("C%d", i), "x<"+word(rnd.Intn(20)), rnd.Intn(2) == 0))
		}
		size := 0
		if len(cur) > 0 {
			size = jsonSize(t, cur)
		}
		g := GrowthFrom(size, len(cur))
		all := append([]Entry{}, cur...)
		for i := rnd.Intn(5); i >= 0; i-- {
			e := Entry{Key: fmt.Sprintf("A%d_%s", i, strings.Trim(word(5), "+/=-")), Value: secret.New(word(rnd.Intn(300))), Secret: rnd.Intn(2) == 0}
			if rnd.Intn(2) == 0 {
				e.Enc = "b64"
			}
			if !keyRe.MatchString(e.Key) {
				continue
			}
			g.Add(e.Key, len(e.Value.Reveal()), e.Enc, e.Secret)
			all = append(all, e)
		}
		if len(all) == 0 {
			continue
		}
		if got, want := g.Size(), jsonSize(t, all); got != want {
			t.Fatalf("round %d: Growth = %d, stored %d (cur %d entries)", round, got, want, len(cur))
		}
	}
}
