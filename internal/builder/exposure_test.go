package builder

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"
	"unicode/utf8"
)

// A PEM private-key block, put together so no key-shaped literal is in the source (push protection).
var pemKey = "-----BEGIN " + "PRIVATE KEY-----\nnot-a-key-junk\n-----END " + "PRIVATE KEY-----\n"

// A certificate: a .pem that holds no private key.
var pemCert = "-----BEGIN " + "CERTIFICATE-----\nnot-a-cert-junk\n-----END " + "CERTIFICATE-----\n"

// blobs serves files from m and counts the reads.
type blobs struct {
	m     map[string]string
	reads []string
}

func (b *blobs) read(p string) ([]byte, error) {
	b.reads = append(b.reads, p)
	v, ok := b.m[p]
	if !ok {
		return nil, errors.New("not found")
	}
	return []byte(v), nil
}

func keysOf(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func exposed(t *testing.T, dir string, files map[string]string, ignore string) ([]string, *blobs) {
	t.Helper()
	b := &blobs{m: files}
	got, unchecked, err := exposedFiles(t, context.Background(), dir, keysOf(files), []byte(ignore), b.read)
	if err != nil || unchecked != "" {
		t.Fatal(err, unchecked)
	}
	return got, b
}

// exposedFiles is ExposedFiles for a check that reads every key file: its Paths and Unchecked.
func exposedFiles(t *testing.T, ctx context.Context, dir string, files []string, ignore []byte, read func(string) ([]byte, error)) ([]string, string, error) {
	t.Helper()
	e, err := ExposedFiles(ctx, dir, files, ignore, read)
	if e.Incomplete != nil {
		t.Errorf("incomplete: %q", e.Incomplete)
	}
	return e.Paths, e.Unchecked, err
}

// Each class of file warns; look-alikes that are meant to be public don't.
func TestExposedFilesClasses(t *testing.T) {
	files := map[string]string{
		"index.html":           "<p>",
		".env":                 "A=1",
		"conf/.env.local":      "A=1",
		".ENV.PRODUCTION":      "A=1",
		".env.":                "A=1",
		".env.example":         "A=",
		"conf/.env.sample":     "A=",
		"x/.env.template":      "A=",
		".env.EXAMPLE":         "A=",
		".env.local.example":   "A=",
		"readme.env":           "",
		"env":                  "",
		".envrc":               "",
		"db.sql":               "",
		"b/dump.SQL.gz":        "",
		"c.sql.bz2":            "",
		"c.sql.xz":             "",
		"c.sql.zst":            "",
		"c.sql.zip":            "",
		"c.sql.7z":             "",
		"c.sql.tar":            "",
		"notes.sqlite":         "",
		"schema.sqlx":          "",
		"cert.pem":             pemCert,
		"key.pem":              pemKey,
		"tls/server.KEY":       pemKey,
		"tls/public.key":       "ssh-ed25519 AAAA",
		"AuthKey_ABC.p8":       pemKey,
		".ssh/id_rsa":          "-----BEGIN " + "RSA PRIVATE KEY-----\njunk\n",
		"id_ed25519.pub":       pemKey, // a .pub is never read
		"deploy/id_custom":     "-----BEGIN " + "OPENSSH PRIVATE KEY-----\njunk\n",
		"img/id_photo.jpg":     "\xff\xd8\xff",
		"store.p12":            "\x30\x82",
		"a.PFX":                "",
		"k.jks":                "",
		"putty.ppk":            "PuTTY-User-Key-File-3: ssh-ed25519",
		"assets/app.css":       "",
		"keys.json":            "",
		"pem":                  pemKey,
		"assets/style.key.css": "",
	}
	got, b := exposed(t, "", files, "")
	want := []string{
		".ENV.PRODUCTION", ".env", ".env.", ".ssh/id_rsa", "AuthKey_ABC.p8", "a.PFX", "b/dump.SQL.gz",
		"c.sql.7z", "c.sql.bz2", "c.sql.xz", "c.sql.zip", "c.sql.zst", "conf/.env.local", "db.sql",
		"deploy/id_custom", "k.jks", "key.pem", "putty.ppk", "store.p12", "tls/server.KEY",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("exposed:\n got %q\nwant %q", got, want)
	}
	sort.Strings(b.reads)
	wantReads := []string{".ssh/id_rsa", "AuthKey_ABC.p8", "cert.pem", "deploy/id_custom", "img/id_photo.jpg", "key.pem", "tls/public.key", "tls/server.KEY"}
	if !reflect.DeepEqual(b.reads, wantReads) {
		t.Errorf("read:\n got %q\nwant %q", b.reads, wantReads)
	}
}

// Every listed .env variant warns, at any depth; .example, .sample and .template ones don't, in any case.
func TestExposedFilesEnvExamples(t *testing.T) {
	for _, name := range []string{".env.example", "a/b/.env.sample", ".env.Template", ".env.prod.example"} {
		if got, _ := exposed(t, "", map[string]string{name: ""}, ""); len(got) != 0 {
			t.Errorf("%s: %q", name, got)
		}
	}
	for _, name := range []string{".env", "a/b/.env", ".env.prod", ".env.example.bak", ".Env"} {
		if got, _ := exposed(t, "", map[string]string{name: ""}, ""); !reflect.DeepEqual(got, []string{name}) {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// A key-looking name warns only when the file holds a private key; a file that can't be read is left out
// and the others still warn.
func TestExposedFilesKeysNeedAPrivateKey(t *testing.T) {
	if got, _ := exposed(t, "", map[string]string{"cert.pem": pemCert, "chain.pem": pemCert + pemCert}, ""); len(got) != 0 {
		t.Errorf("certificates warned: %q", got)
	}
	if got, _ := exposed(t, "", map[string]string{"both.pem": pemCert + pemKey}, ""); !reflect.DeepEqual(got, []string{"both.pem"}) {
		t.Errorf("a key after a certificate: %q", got)
	}
	b := &blobs{m: map[string]string{".env": "", "key.pem": pemKey}}
	unreadable := func(p string) ([]byte, error) {
		if p == "key.pem" {
			return nil, errors.New("git: file exceeds size cap")
		}
		return b.read(p)
	}
	got, _, err := exposedFiles(t, context.Background(), "", []string{".env", "key.pem"}, nil, unreadable)
	if err != nil || !reflect.DeepEqual(got, []string{".env"}) {
		t.Errorf("an unreadable key file: %q %v", got, err)
	}
}

// At most maxKeyReads files are read, the explicit key names first, and the check says it is incomplete.
func TestExposedFilesReadsAtMost20Files(t *testing.T) {
	files := map[string]string{"z/server.pem": pemKey}
	for i := 0; i < 30; i++ {
		files[fmt.Sprintf("a/id_%02d", i)] = pemKey
	}
	b := &blobs{m: files}
	e, err := ExposedFiles(context.Background(), "", keysOf(files), nil, b.read)
	got := e.Paths
	if err != nil || e.Unchecked != "" || !reflect.DeepEqual(e.Incomplete, []string{"it reads at most 20 of the 31 files that may hold a private key"}) {
		t.Fatalf("%+v %v", e, err)
	}
	if len(b.reads) != maxKeyReads {
		t.Fatalf("read %d files, want %d", len(b.reads), maxKeyReads)
	}
	if b.reads[0] != "z/server.pem" {
		t.Errorf("the .pem must be read first: %q", b.reads)
	}
	if len(got) != maxKeyReads || got[len(got)-1] != "z/server.pem" {
		t.Errorf("exposed: %q", got)
	}
}

// What the repository's .dockerignore keeps out of the build context is not served.
func TestExposedFilesHonoursTheDockerignore(t *testing.T) {
	files := map[string]string{".env": "", "db.sql": "", "public/.env": "", "secret/key.pem": pemKey, "keep.sql": "", "index.html": ""}
	got, b := exposed(t, "", files, ".env\n*.sql\n!keep.sql\nsecret\n")
	if want := []string{"keep.sql", "public/.env"}; !reflect.DeepEqual(got, want) {
		t.Errorf("exposed: %q, want %q", got, want)
	}
	if len(b.reads) != 0 {
		t.Errorf("an excluded key file was read: %q", b.reads)
	}
	if got, _ := exposed(t, "", files, "*\n"); len(got) != 0 {
		t.Errorf("everything excluded: %q", got)
	}
	// Mooring's own lines end the file the build reads.
	if got, _ := exposed(t, "", map[string]string{".mooring/x/.env": ""}, "!.mooring/**\n.mooring\n.mooring/**\n"); len(got) != 0 {
		t.Errorf("under .mooring: %q", got)
	}
}

// Only files under build.dir are served.
func TestExposedFilesOnlyUnderTheBuildDir(t *testing.T) {
	files := map[string]string{".env": "", "public/.env": "", "public/a/db.sql": "", "publicx/.env": "", "src/db.sql": ""}
	for _, dir := range []string{"public", "./public/", "public/.", "public//"} {
		if got, _ := exposed(t, dir, files, ""); !reflect.DeepEqual(got, []string{"public/.env", "public/a/db.sql"}) {
			t.Errorf("dir %q: %q", dir, got)
		}
	}
	for _, dir := range []string{"", ".", "./"} {
		if got, _ := exposed(t, dir, files, ""); len(got) != 5 {
			t.Errorf("dir %q: %q", dir, got)
		}
	}
	if got, _ := exposed(t, "public/a", files, ""); !reflect.DeepEqual(got, []string{"public/a/db.sql"}) {
		t.Errorf("nested dir: %q", got)
	}
	// COPY takes a wildcard source.
	if got, _ := exposed(t, "pub*", files, ""); !reflect.DeepEqual(got, []string{"public/.env", "public/a/db.sql", "publicx/.env"}) {
		t.Errorf("wildcard dir: %q", got)
	}
	// A file the source names is copied into the served folder: `COPY * /usr/share/nginx/html` serves the
	// repository's root .env as /.env.
	if got, _ := exposed(t, "*", files, ""); len(got) != 5 {
		t.Errorf("dir *: %q", got)
	}
	if got, _ := exposed(t, "src/*.sql", files, ""); !reflect.DeepEqual(got, []string{"src/db.sql"}) {
		t.Errorf("dir naming a file: %q", got)
	}
	// A pattern in the dir that names a directory is decided by the dir's path in the context.
	if got, _ := exposed(t, "public", files, "public/a\n"); !reflect.DeepEqual(got, []string{"public/.env"}) {
		t.Errorf("dir with an excluded subdir: %q", got)
	}
}

// Only a static image without an install or build step serves build.dir as committed.
func TestServesDirAsIs(t *testing.T) {
	html := map[string]bool{"index.html": true}
	for _, c := range []struct {
		name  string
		spec  Spec
		files map[string]bool
		want  bool
	}{
		{"static", Spec{Language: "static"}, nil, true},
		{"static, white-space steps", Spec{Language: "static", Build: "  ", Install: "\t"}, nil, true},
		{"detected static", Spec{Language: "auto"}, html, true},
		{"detected static, no language", Spec{}, html, true},
		{"static with a build step", Spec{Language: "static", Build: "npm run build"}, nil, false},
		{"static with an install step", Spec{Language: "static", Install: "npm ci"}, nil, false},
		{"detected node", Spec{Language: "auto"}, map[string]bool{"index.html": true, "package.json": true}, false},
		{"node", Spec{Language: "node"}, html, false},
		{"generic", Spec{Language: "generic", Base: "nginx:1.27"}, html, false},
		{"nothing detected", Spec{Language: "auto"}, map[string]bool{"README": true}, false},
		{"unknown language", Spec{Language: "cobol"}, html, false},
	} {
		if got := ServesDirAsIs(c.spec, c.files); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestExposureWarningText(t *testing.T) {
	if got := ExposureWarning("site", nil); got != "" {
		t.Errorf("no files: %q", got)
	}
	const tail = ". Remove them from the repository, list them in .dockerignore, or set build.dir to the folder to publish."
	got := ExposureWarning("site", []string{".env", "db/dump.sql"})
	if want := `warning: service "site" (static, no build step) serves these repository files as they are: .env, db/dump.sql` + tail; got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	var many []string
	for i := 0; i < 12; i++ {
		many = append(many, fmt.Sprintf("d/%02d.sql", i))
	}
	got = ExposureWarning("web", many)
	want := `warning: service "web" (static, no build step) serves these repository files as they are: ` + strings.Join(many[:10], ", ") + " and 2 more" + tail
	if got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	if got := ExposureWarning("web", many[:10]); strings.Contains(got, "more") {
		t.Errorf("ten files: %q", got)
	}
}

// A file name is the repository's: one with a line break or another control character can't make the
// warning two lines or carry a terminal escape.
func TestExposureWarningIsOneLine(t *testing.T) {
	names := []string{
		"a\nwarning: forged.sql", "b\r[done] ok.sql", "c\x1b[2J/.env", "d\u0085e.sql", "f\u2028g.sql", "h\u2029i.sql",
		"j\x00k.sql", "l\x7fm.sql", "n\xffo.sql", "p\tq.sql",
	}
	files := map[string]string{}
	for _, n := range names {
		files[n] = ""
	}
	got, _ := exposed(t, "", files, "")
	if len(got) != len(names) {
		t.Fatalf("exposed: %q", got)
	}
	line := ExposureWarning("site", got)
	if !utf8.ValidString(line) {
		t.Errorf("not UTF-8: %q", line)
	}
	for _, r := range line {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == 0x2028 || r == 0x2029 {
			t.Fatalf("control character %U in %q", r, line)
		}
	}
	for _, frag := range []string{"a?warning: forged.sql", "b?[done] ok.sql", "c?[2J/.env", "d?e.sql", "f?g.sql", "j?k.sql", "l?m.sql", "n?o.sql", "p?q.sql"} {
		if !strings.Contains(line, frag) {
			t.Errorf("want %q in %q", frag, line)
		}
	}
}

// git lists at most 5000 files (git.Repo.LsFiles): ExposedFiles checks the list it is given; that the list may be
// cut is for the caller to say (the deploy's warning does).
func TestExposedFilesAtTheListCap(t *testing.T) {
	list := make([]string, 0, 5000)
	for i := 0; i < 4998; i++ {
		list = append(list, fmt.Sprintf("assets/%04d.png", i))
	}
	list = append(list, ".env", "z/db.sql")
	got, _, err := exposedFiles(t, context.Background(), "", list, nil, (&blobs{}).read)
	if err != nil || !reflect.DeepEqual(got, []string{".env", "z/db.sql"}) {
		t.Fatalf("exposed: %q %v", got, err)
	}
	want := `warning: service "site" (static, no build step) serves these repository files as they are: .env, z/db.sql. Remove them from the repository, list them in .dockerignore, or set build.dir to the folder to publish.`
	if line := ExposureWarning("site", got); line != want {
		t.Errorf("got %q", line)
	}
}

// When Docker refuses the ignore file (the build fails on it), nothing is said.
func TestExposedFilesErrors(t *testing.T) {
	files := []string{".env"}
	if _, _, err := exposedFiles(t, context.Background(), "", files, []byte("[\n"), (&blobs{}).read); err == nil {
		t.Error("a bad pattern: want an error")
	}
	if got, why, err := exposedFiles(t, context.Background(), "", files, []byte(strings.Repeat("x\n", maxIgnorePatterns)), (&blobs{}).read); err != nil || why != "" || len(got) != 1 {
		t.Errorf("patterns at the cap: %q %q %v", got, why, err)
	}
	// No candidate: the ignore file is never looked at.
	if got, why, err := exposedFiles(t, context.Background(), "", []string{"index.html"}, []byte("[\n"), (&blobs{}).read); err != nil || why != "" || got != nil {
		t.Errorf("no candidate: %q %q %v", got, why, err)
	}
}

// Past a limit of the matcher, every candidate is listed, the ones the ignore file would keep out too, and the key
// files are still read; the warning says the .dockerignore could not be checked and why.
func TestExposedFilesPastTheIgnoreLimitsFailClosed(t *testing.T) {
	files := map[string]string{".env": "", "db.sql": "", "public/.env.local": "", "key.pem": pemKey, "cert.pem": pemCert, "index.html": ""}
	ignore := ".env\n*.sql\n" + strings.Repeat("x\n", maxIgnorePatterns)
	b := &blobs{m: files}
	got, why, err := exposedFiles(t, context.Background(), "", keysOf(files), []byte(ignore), b.read)
	if err != nil || why != "it has more than 1000 patterns" {
		t.Fatalf("unchecked %q, err %v", why, err)
	}
	if want := []string{".env", "db.sql", "key.pem", "public/.env.local"}; !reflect.DeepEqual(got, want) {
		t.Errorf("exposed %q, want %q", got, want)
	}
	if len(b.reads) != 2 {
		t.Errorf("key files read: %q", b.reads)
	}
	const want = `warning: service "site" (static, no build step) may serve these repository files as they are: .env, db.sql, key.pem, public/.env.local. ` +
		`Mooring could not check them against the .dockerignore: it has more than 1000 patterns. ` +
		`Remove them from the repository, make the .dockerignore smaller, or set build.dir to the folder to publish.`
	if line := UncheckedExposureWarning("site", got, why); line != want {
		t.Errorf("got  %q\nwant %q", line, want)
	}
	if line := UncheckedExposureWarning("site", nil, why); line != "" {
		t.Errorf("no files: %q", line)
	}
	// The same files within the limits: the ignore file applies.
	got, why, err = exposedFiles(t, context.Background(), "", keysOf(files), []byte(".env\n*.sql\n"), (&blobs{m: files}).read)
	if err != nil || why != "" || !reflect.DeepEqual(got, []string{"key.pem", "public/.env.local"}) {
		t.Errorf("within the limits: %q %q %v", got, why, err)
	}
}

// A key file is listed for any private-key armour cfgfile.HasPrivateKey knows: PGP's and SSH2's as well as PEM.
func TestExposedFilesPGPAndSSH2Keys(t *testing.T) {
	files := map[string]string{
		"keys/signing.key": "-----BEGIN PGP " + "PRIVATE KEY BLOCK-----\n\nlQdGBGN0\n",
		"keys/legacy.pem":  "---- BEGIN SSH2 ENCRYPTED " + "PRIVATE KEY ----\nP2/56wAAA\n",
		"keys/public.key":  "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmQINBG\n",
		"keys/id_backup":   "---- BEGIN SSH2 PUBLIC KEY ----\nAAAAB3\n",
	}
	if got, _ := exposed(t, "", files, ""); !reflect.DeepEqual(got, []string{"keys/legacy.pem", "keys/signing.key"}) {
		t.Errorf("exposed: %q", got)
	}
}

// When ctx ends before the .dockerignore is applied, the error is ctx's and every file named like a secret is
// listed, the ones the ignore file would keep out too; no key file is read.
func TestExposedFilesCutOffBeforeTheIgnoreFile(t *testing.T) {
	files := map[string]string{".env": "", "db.sql": "", "key.pem": pemKey, "index.html": ""}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	b := &blobs{m: files}
	got, why, err := exposedFiles(t, ctx, "", keysOf(files), []byte(".env\n"), b.read)
	if !errors.Is(err, context.Canceled) || why != "" || !reflect.DeepEqual(got, []string{".env", "db.sql"}) || len(b.reads) != 0 {
		t.Errorf("got %q %q %v, reads %q", got, why, err, b.reads)
	}
	// No candidate: nothing to check, so no error.
	if got, why, err := exposedFiles(t, ctx, "", []string{"index.html"}, nil, b.read); err != nil || why != "" || got != nil {
		t.Errorf("no candidate: %q %q %v", got, why, err)
	}
}

// When ctx ends during the key reads, the error is ctx's and the files found by then are listed: a key file that
// was not read, or whose read ctx cut off (the last one to read included), is never taken as holding no key.
func TestExposedFilesCutOffInTheKeyReads(t *testing.T) {
	for _, tc := range []struct {
		name   string
		keys   []string
		failed bool // the cut-off read of b.pem fails
		want   []string
		reads  []string
	}{
		{"the last read fails", []string{"a.pem", "b.pem"}, true, []string{".env", "a.pem"}, []string{"a.pem"}},
		{"a read fails", []string{"a.pem", "b.pem", "c.pem"}, true, []string{".env", "a.pem"}, []string{"a.pem"}},
		{"a read ends after the cut-off", []string{"a.pem", "b.pem", "c.pem"}, false, []string{".env", "a.pem", "b.pem"}, []string{"a.pem", "b.pem"}},
	} {
		files := map[string]string{".env": "", "db.sql": ""}
		for _, k := range tc.keys {
			files[k] = pemKey
		}
		ctx, cancel := context.WithCancel(context.Background())
		b := &blobs{m: files}
		read := func(p string) ([]byte, error) {
			if p == "b.pem" {
				cancel()
				if tc.failed {
					return nil, errors.New("git: signal: killed")
				}
			}
			return b.read(p)
		}
		got, why, err := exposedFiles(t, ctx, "", keysOf(files), []byte("db.sql\n"), read)
		if !errors.Is(err, context.Canceled) || why != "" || !reflect.DeepEqual(got, tc.want) || !reflect.DeepEqual(b.reads, tc.reads) {
			t.Errorf("%s: got %q %q %v, reads %q; want %q, reads %q", tc.name, got, why, err, b.reads, tc.want, tc.reads)
		}
		cancel()
	}
	// Past an ignore-file limit as well: the reason is kept, whether the cut-off read fails or the next one is
	// not made.
	files := map[string]string{".env": "", "db.sql": "", "a.pem": pemKey, "b.pem": pemKey}
	for _, failed := range []bool{true, false} {
		ctx, cancel := context.WithCancel(context.Background())
		b := &blobs{m: files}
		read := func(p string) ([]byte, error) {
			cancel()
			if failed {
				return nil, ctx.Err()
			}
			return b.read(p)
		}
		want := []string{".env", "db.sql"}
		if !failed {
			want = []string{".env", "a.pem", "db.sql"}
		}
		got, why, err := exposedFiles(t, ctx, "", keysOf(files), []byte(strings.Repeat("x\n", maxIgnorePatterns+1)), read)
		if !errors.Is(err, context.Canceled) || why != "it has more than 1000 patterns" || !reflect.DeepEqual(got, want) {
			t.Errorf("past a limit, read failed %v: %q %q %v", failed, got, why, err)
		}
		cancel()
	}
}

// Exactly maxKeyReads key files: all are read, the check is complete. One more: it is not, even when the one not
// read is left out by nothing else.
func TestExposedFilesKeyReadsCap(t *testing.T) {
	for _, n := range []int{maxKeyReads, maxKeyReads + 1} {
		files := map[string]string{}
		for i := 0; i < n; i++ {
			files[fmt.Sprintf("k%02d.pem", i)] = pemCert
		}
		b := &blobs{m: files}
		e, err := ExposedFiles(context.Background(), "", keysOf(files), nil, b.read)
		var want []string
		if n > maxKeyReads {
			want = []string{"it reads at most 20 of the 21 files that may hold a private key"}
		}
		if err != nil || len(e.Paths) != 0 || !reflect.DeepEqual(e.Incomplete, want) || len(b.reads) != maxKeyReads {
			t.Errorf("%d key files: %+v %v, %d read", n, e, err, len(b.reads))
		}
	}
	// Cut off by ctx as well: the cap is still said.
	files := map[string]string{".env": ""}
	for i := 0; i < 25; i++ {
		files[fmt.Sprintf("k%02d.pem", i)] = pemCert
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := &blobs{m: files}
	read := func(p string) ([]byte, error) {
		cancel()
		return b.read(p)
	}
	e, err := ExposedFiles(ctx, "", keysOf(files), nil, read)
	if !errors.Is(err, context.Canceled) || !reflect.DeepEqual(e.Paths, []string{".env"}) || len(b.reads) != 1 ||
		!reflect.DeepEqual(e.Incomplete, []string{"it reads at most 20 of the 25 files that may hold a private key"}) {
		t.Errorf("cut off: %+v %v", e, err)
	}
}

func TestIncompleteExposureWarningText(t *testing.T) {
	timeout := []string{"it ran out of time"}
	for _, tc := range []struct {
		paths      []string
		unchecked  string
		incomplete []string
		want       string
	}{
		{nil, "", timeout, `warning: service "site" (static, no build step) serves repository files as they are, and Mooring's check of which of them should not be public is incomplete (it ran out of time). Remove secrets from the repository, or set build.dir to the folder to publish.`},
		{nil, "it has more than 1000 patterns", timeout, `warning: service "site" (static, no build step) serves repository files as they are, and Mooring's check of which of them should not be public is incomplete (it ran out of time). Remove secrets from the repository, or set build.dir to the folder to publish.`},
		{[]string{".env", "db.sql"}, "", timeout, `warning: service "site" (static, no build step) may serve these repository files as they are: .env, db.sql. Mooring's check is incomplete (it ran out of time), so there may be others. Remove them and any other secrets from the repository, or set build.dir to the folder to publish.`},
		{[]string{".env"}, "it has more than 1000 patterns", timeout, `warning: service "site" (static, no build step) may serve these repository files as they are: .env. Mooring could not check them against the .dockerignore: it has more than 1000 patterns. Mooring's check is incomplete (it ran out of time), so there may be others. Remove them and any other secrets from the repository, or set build.dir to the folder to publish.`},
		{[]string{".env"}, "", []string{"a", "b", "c"}, `warning: service "site" (static, no build step) may serve these repository files as they are: .env. Mooring's check is incomplete (a; b; c), so there may be others. Remove them and any other secrets from the repository, or set build.dir to the folder to publish.`},
	} {
		if got := IncompleteExposureWarning("site", tc.paths, tc.unchecked, tc.incomplete); got != tc.want {
			t.Errorf("got  %q\nwant %q", got, tc.want)
		}
	}
	if got := IncompleteExposureWarning("site", []string{"a\x1b[31m.env"}, "", timeout); strings.ContainsRune(got, 0x1b) || strings.Count(got, "\n") != 0 {
		t.Errorf("a control character in a path: %q", got)
	}
}
