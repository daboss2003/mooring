package rekey

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/alertstore"
	"github.com/daboss2003/mooring/internal/cfgfile"
	"github.com/daboss2003/mooring/internal/cfgstore"
	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/gitstore"
	"github.com/daboss2003/mooring/internal/ops"
	"github.com/daboss2003/mooring/internal/sandbox"
	"github.com/daboss2003/mooring/internal/secret"
	"github.com/daboss2003/mooring/internal/setupstore"
	"github.com/daboss2003/mooring/internal/store"
)

var (
	oldKey   = bytes.Repeat([]byte{1}, 32)
	newKey   = bytes.Repeat([]byte{2}, 32)
	otherKey = bytes.Repeat([]byte{3}, 32)
)

func newCipher(t *testing.T, key, prev []byte) *secret.Cipher {
	t.Helper()
	c, err := secret.NewCipher(key, prev)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// keys holds the ciphers of a key change: before (the old key alone), after (the new key, the old one as
// previous), onlyNew (the new key alone, once the previous key is removed) and stranger (an unrelated key).
type keys struct{ before, after, onlyNew, stranger *secret.Cipher }

func newKeys(t *testing.T) keys {
	return keys{
		before:   newCipher(t, oldKey, nil),
		after:    newCipher(t, newKey, oldKey),
		onlyNew:  newCipher(t, newKey, nil),
		stranger: newCipher(t, otherKey, nil),
	}
}

// openDB is the real database: every migration, and one connection.
func openDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "mooring.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// run runs Columns under a deadline: the database has one connection, so a statement run while rows are
// open waits for the deadline and fails the test instead of returning.
func run(t *testing.T, db *store.DB, c *secret.Cipher) Result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := Columns(ctx, db, c)
	if err != nil {
		t.Fatalf("Columns: %v", err)
	}
	if len(res) != len(columns) {
		t.Fatalf("Result has %d columns, want %d", len(res), len(columns))
	}
	for i, cnt := range res {
		if cnt.Column != columns[i] {
			t.Fatalf("Result[%d] is %v, want %v", i, cnt.Column, columns[i])
		}
	}
	return res
}

func countOf(res Result, col Column) Count {
	for _, c := range res {
		if c.Column == col {
			return c
		}
	}
	return Count{}
}

// stored is col's values by key (NULLs and empty values left out), read straight from the table.
func stored(t *testing.T, db *store.DB, col Column) map[string][]byte {
	t.Helper()
	rows, err := db.Query("SELECT " + col.Key + ", " + col.Value + " FROM " + col.Table)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string][]byte{}
	for rows.Next() {
		var k any
		var v []byte
		if err := rows.Scan(&k, &v); err != nil {
			t.Fatal(err)
		}
		if len(v) > 0 {
			out[fmt.Sprint(k)] = v
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func col(table, value string) Column {
	for _, c := range columns {
		if c.Table == table && c.Value == value {
			return c
		}
	}
	panic("rekey test: no column " + table + "." + value)
}

// storeCase writes values of one or more columns through the store that owns them, and reads them back
// through that store's own read path.
type storeCase struct {
	name  string
	wrote map[Column]int // the values write makes, by column
	// write stores the values sealed with c; read reads them back through the store with c, and want is
	// what read returns for them.
	write func(t *testing.T, db *store.DB, c *secret.Cipher) (read func(c *secret.Cipher) (string, error), want string)
}

func storeCases() []storeCase {
	ctx := context.Background()
	repo := gitstore.SaveInput{Project: "shop", RepoURL: "https://github.com/o/r.git", Ref: "refs/heads/main", BuildPolicy: "never"}
	return []storeCase{
		{
			name:  "ops shared secret",
			wrote: map[Column]int{col("app_ops", "secret_enc"): 1},
			write: func(t *testing.T, db *store.DB, c *secret.Cipher) (func(*secret.Cipher) (string, error), string) {
				sec := "ops-shared-secret-0123456789"
				if err := ops.NewConfigStore(db, c).Set("shop", ops.SetInput{Enabled: true, BaseURL: "http://web:8080", SecretHeader: "X-Ops-Secret", NewSecret: &sec, OpsMode: "auto"}); err != nil {
					t.Fatal(err)
				}
				return func(c *secret.Cipher) (string, error) {
					cfg, ok, err := ops.NewConfigStore(db, c).Get("shop")
					if err != nil || !ok || !cfg.HasSecret {
						return "", fmt.Errorf("ok=%v hasSecret=%v err=%v", ok, cfg.HasSecret, err)
					}
					return cfg.Secret.Reveal(), nil
				}, sec
			},
		},
		{
			name:  "environment, current and older version",
			wrote: map[Column]int{col("env_blobs", "blob_enc"): 2},
			write: func(t *testing.T, db *store.DB, c *secret.Cipher) (func(*secret.Cipher) (string, error), string) {
				st := envstore.New(db, c)
				for _, v := range []string{"one", "two"} {
					if _, err := st.Save(ctx, "shop", []envstore.Entry{{Key: "TOKEN", Value: secret.New(v), Secret: true}}, "test"); err != nil {
						t.Fatal(err)
					}
				}
				return func(c *secret.Cipher) (string, error) {
					st := envstore.New(db, c)
					cur, _, err := st.Current("shop")
					if err != nil {
						return "", err
					}
					// The older version is read by rolling back to it.
					if _, err := st.Rollback(ctx, "shop", 1, "test", nil); err != nil {
						return "", err
					}
					old, _, err := st.Current("shop")
					if err != nil {
						return "", err
					}
					return cur[0].Value.Reveal() + "," + old[0].Value.Reveal(), nil
				}, "two,one"
			},
		},
		{
			name:  "config file templates",
			wrote: map[Column]int{col("app_config_files", "template_enc"): 2},
			write: func(t *testing.T, db *store.DB, c *secret.Cipher) (func(*secret.Cipher) (string, error), string) {
				st := cfgstore.New(db, c)
				for _, n := range []string{"a", "b"} {
					in := cfgstore.SaveInput{Name: n + ".conf", RelPath: n + ".conf", Template: n + " = {{hm.host}}\n", Bindings: []cfgfile.Binding{{Key: "host", Source: "app:slug"}}}
					if err := st.SaveConfigFile(ctx, "shop", in); err != nil {
						t.Fatal(err)
					}
				}
				return func(c *secret.Cipher) (string, error) {
					files, err := cfgstore.New(db, c).ConfigFiles("shop")
					if err != nil {
						return "", err
					}
					var out []string
					for _, f := range files {
						out = append(out, f.Template.Reveal())
					}
					return strings.Join(out, ""), nil
				}, "a = {{hm.host}}\nb = {{hm.host}}\n"
			},
		},
		{
			name:  "git token",
			wrote: map[Column]int{col("app_git", "cred_enc"): 1},
			write: func(t *testing.T, db *store.DB, c *secret.Cipher) (func(*secret.Cipher) (string, error), string) {
				in, tok := repo, "ghp_exampletoken"
				in.NewCred, in.CredKind = &tok, "token"
				if err := gitstore.New(db, c).Save(ctx, in); err != nil {
					t.Fatal(err)
				}
				return func(c *secret.Cipher) (string, error) {
					cr, err := gitstore.New(db, c).Creds(context.Background(), "shop")
					return cr.Token, err
				}, tok
			},
		},
		{
			name:  "git ssh key and known_hosts",
			wrote: map[Column]int{col("app_git", "cred_enc"): 1, col("app_git", "known_hosts_enc"): 1},
			write: func(t *testing.T, db *store.DB, c *secret.Cipher) (func(*secret.Cipher) (string, error), string) {
				in, key := repo, "-----BEGIN OPENSSH PRIVATE KEY-----\nexample\n-----END OPENSSH PRIVATE KEY-----\n"
				in.NewCred, in.CredKind, in.KnownHosts = &key, "ssh", "github.com ssh-ed25519 AAAAexample\n"
				if err := gitstore.New(db, c).Save(ctx, in); err != nil {
					t.Fatal(err)
				}
				return func(c *secret.Cipher) (string, error) {
					cr, err := gitstore.New(db, c).Creds(context.Background(), "shop")
					return cr.SSHKey + cr.KnownHosts, err
				}, key + in.KnownHosts
			},
		},
		{
			name:  "webhook signing secret",
			wrote: map[Column]int{col("app_git", "webhook_secret_enc"): 1},
			write: func(t *testing.T, db *store.DB, c *secret.Cipher) (func(*secret.Cipher) (string, error), string) {
				st := gitstore.New(db, c)
				if err := st.Save(ctx, repo); err != nil {
					t.Fatal(err)
				}
				token, signing, err := st.RotateWebhook(ctx, "shop")
				if err != nil {
					t.Fatal(err)
				}
				return func(c *secret.Cipher) (string, error) {
					project, sec, ok := gitstore.New(db, c).WebhookLookup(token)
					if !ok || project != "shop" {
						return "", fmt.Errorf("webhook lookup: ok=%v project=%q", ok, project)
					}
					return string(sec), nil
				}, signing
			},
		},
		{
			name:  "setup script",
			wrote: map[Column]int{col("setup_scripts", "script_enc"): 1},
			write: func(t *testing.T, db *store.DB, c *secret.Cipher) (func(*secret.Cipher) (string, error), string) {
				ss := sandbox.ScriptSet{Script: "#!/bin/sh\necho secret-logic\n", Trigger: sandbox.TriggerOnDemand}
				if err := setupstore.New(db, c).Save(ctx, "shop", ss, false); err != nil {
					t.Fatal(err)
				}
				return func(c *secret.Cipher) (string, error) {
					got, ok, err := setupstore.New(db, c).Get("shop")
					if err == nil && !ok {
						err = errors.New("no setup script")
					}
					return got.Script, err
				}, ss.Script
			},
		},
		{
			name:  "alert channel",
			wrote: map[Column]int{col("alert_channels", "config_enc"): 1},
			write: func(t *testing.T, db *store.DB, c *secret.Cipher) (func(*secret.Cipher) (string, error), string) {
				cfg := `{"url":"http://127.0.0.1:2586/alerts","topic":"alerts","token":"tk_write","sub_user":"reader","sub_pass":"pw-read","base_url":"https://ntfy.example.com"}`
				if err := alertstore.New(db, c).SaveChannel(ctx, "phone", "ntfy_managed", []byte(cfg)); err != nil {
					t.Fatal(err)
				}
				return func(c *secret.Cipher) (string, error) {
					info, ok, err := alertstore.New(db, c).ManagedNtfy()
					if err == nil && !ok {
						err = errors.New("no channel")
					}
					return info.Username + ":" + info.Password, err
				}, "reader:pw-read"
			},
		},
		{
			name:  "GitHub token",
			wrote: map[Column]int{col("github_connection", "token_enc"): 1},
			write: func(t *testing.T, db *store.DB, c *secret.Cipher) (func(*secret.Cipher) (string, error), string) {
				if err := gitstore.New(db, c).SaveGitHubConn(ctx, "octo", "gho_exampletoken"); err != nil {
					t.Fatal(err)
				}
				return func(c *secret.Cipher) (string, error) {
					conn, ok, err := gitstore.New(db, c).GitHubConn(ctx)
					if err == nil && !ok {
						err = errors.New("no connection")
					}
					return conn.Token, err
				}, "gho_exampletoken"
			},
		},
	}
}

// Every column, written through the store that owns it: a value under the previous key is sealed again
// under the current one and reads back through the store with the current key alone; a value already
// under the current key, or under an unrelated key, is left byte for byte; without a previous key nothing
// is written.
func TestColumnsThroughTheStores(t *testing.T) {
	k := newKeys(t)
	variants := []struct {
		name           string
		writer, runner *secret.Cipher
		reader         *secret.Cipher // reads the values afterwards
		want           func(n int) Count
		rewritten      bool
	}{
		{"under the previous key", k.before, k.after, k.onlyNew, func(n int) Count { return Count{Rekeyed: n} }, true},
		{"under the current key", k.onlyNew, k.after, k.onlyNew, func(n int) Count { return Count{Current: n} }, false},
		{"under neither key", k.stranger, k.after, k.stranger, func(n int) Count { return Count{Unreadable: n} }, false},
		{"no previous key", k.before, k.onlyNew, k.before, func(n int) Count { return Count{Unreadable: n} }, false},
	}
	covered := map[Column]bool{}
	for _, sc := range storeCases() {
		for c := range sc.wrote {
			covered[c] = true
		}
		for _, v := range variants {
			t.Run(sc.name+"/"+v.name, func(t *testing.T) {
				db := openDB(t)
				read, want := sc.write(t, db, v.writer)
				before := map[Column]map[string][]byte{}
				for c, n := range sc.wrote {
					before[c] = stored(t, db, c)
					if len(before[c]) != n {
						t.Fatalf("%v holds %d values after the write, want %d", c, len(before[c]), n)
					}
				}

				res := run(t, db, v.runner)

				for _, cnt := range res {
					wantCnt := Count{Column: cnt.Column}
					if n, ok := sc.wrote[cnt.Column]; ok {
						wantCnt = v.want(n)
						wantCnt.Column = cnt.Column
					}
					if cnt != wantCnt {
						t.Errorf("count %+v, want %+v", cnt, wantCnt)
					}
				}
				for c, was := range before {
					now := stored(t, db, c)
					if len(now) != len(was) {
						t.Fatalf("%v: %d values, had %d", c, len(now), len(was))
					}
					for key, old := range was {
						switch {
						case !v.rewritten && !bytes.Equal(now[key], old):
							t.Errorf("%v %s was rewritten", c, key)
						case v.rewritten && bytes.Equal(now[key], old):
							t.Errorf("%v %s was not sealed again", c, key)
						case v.rewritten:
							if _, err := k.onlyNew.Open(now[key]); err != nil {
								t.Errorf("%v %s does not open with the current key alone", c, key)
							}
						}
					}
				}
				got, err := read(v.reader)
				if err != nil || got != want {
					t.Errorf("read back through the store: %q, %v; want %q", got, err, want)
				}
			})
		}
	}
	for _, c := range columns {
		if !covered[c] {
			t.Errorf("%v has no store case", c)
		}
	}
}

// NULL and empty values are not values: not counted, not touched.
func TestColumnsSkipsNoValue(t *testing.T) {
	k := newKeys(t)
	db := openDB(t)
	ctx := context.Background()
	if err := gitstore.New(db, k.before).Save(ctx, gitstore.SaveInput{Project: "shop", RepoURL: "https://github.com/o/r.git", Ref: "refs/heads/main", BuildPolicy: "never"}); err != nil {
		t.Fatal(err)
	}
	none := ""
	if err := ops.NewConfigStore(db, k.before).Set("shop", ops.SetInput{NewSecret: &none}); err != nil {
		t.Fatal(err)
	}
	if err := ops.NewConfigStore(db, k.before).Set("blog", ops.SetInput{NewSecret: &none}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE app_ops SET secret_enc = X'' WHERE project = 'blog'`); err != nil {
		t.Fatal(err)
	}
	res := run(t, db, k.after)
	for _, cnt := range res {
		if cnt != (Count{Column: cnt.Column}) {
			t.Errorf("count %+v, want none", cnt)
		}
	}
	var typ string
	if err := db.QueryRow(`SELECT typeof(secret_enc) FROM app_ops WHERE project = 'blog'`).Scan(&typ); err != nil || typ != "blob" {
		t.Errorf("the empty value became %q (%v)", typ, err)
	}
}

// The key check is the caller's: Columns leaves it, and every other settings row, as it is.
func TestColumnsLeavesSettings(t *testing.T) {
	k := newKeys(t)
	db := openDB(t)
	blob, err := k.before.Seal([]byte("mooring-key-check-v1"))
	if err != nil {
		t.Fatal(err)
	}
	check := base64.StdEncoding.EncodeToString(blob)
	if _, err := db.Exec(`INSERT INTO settings(key, value) VALUES('key_check_enc', ?), ('tile_order', 'shop')`, check); err != nil {
		t.Fatal(err)
	}
	run(t, db, k.after)
	var got string
	if err := db.QueryRow(`SELECT value FROM settings WHERE key = 'key_check_enc'`).Scan(&got); err != nil || got != check {
		t.Errorf("the key check changed: %v", err)
	}
	for _, c := range columns {
		if c.Table == "settings" {
			t.Errorf("%v: settings rows are not Columns' to re-key", c)
		}
	}
}

// Every column named *_enc in the migrated schema is in the list, and every listed column exists; each
// Key identifies one row: the table's single-column primary key, or rowid in a table that has one.
func TestEveryEncryptedColumnIsListed(t *testing.T) {
	db := openDB(t)
	type table struct{ name, sql string }
	var tables []table
	rows, err := db.Query(`SELECT name, sql FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var tb table
		if err := rows.Scan(&tb.name, &tb.sql); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, tb)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	_ = rows.Close()

	listed := map[string]Column{}
	for _, c := range columns {
		listed[c.Table+"."+c.Value] = c
	}
	found := map[string]bool{}
	for _, tb := range tables {
		type info struct {
			name string
			pk   int
		}
		var cols []info
		rows, err := db.Query(`SELECT name, pk FROM pragma_table_info(?)`, tb.name)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var in info
			if err := rows.Scan(&in.name, &in.pk); err != nil {
				t.Fatal(err)
			}
			cols = append(cols, in)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		_ = rows.Close()
		var pks []string
		for _, in := range cols {
			if in.pk > 0 {
				pks = append(pks, in.name)
			}
		}
		for _, in := range cols {
			name := tb.name + "." + in.name
			if !strings.HasSuffix(in.name, "_enc") {
				continue
			}
			found[name] = true
			c, ok := listed[name]
			if !ok {
				t.Errorf("encrypted column %s is not re-keyed: add it to columns (and a store case)", name)
				continue
			}
			switch {
			case c.Key == "rowid":
				if strings.Contains(strings.ToUpper(tb.sql), "WITHOUT ROWID") {
					t.Errorf("%s: keyed by rowid in a table without one", name)
				}
			case len(pks) != 1 || pks[0] != c.Key:
				t.Errorf("%s: Key %q is not the table's primary key %v", name, c.Key, pks)
			}
		}
	}
	for name := range listed {
		if !found[name] {
			t.Errorf("listed column %s is not in the schema", name)
		}
	}
	if len(found) == 0 {
		t.Fatal("found no encrypted column: the schema query is broken")
	}
}

// seedAll writes values to every column through the stores: two apps under the old key, one under the
// new key and one under an unrelated key, and the GitHub connection under the old key.
func seedAll(t *testing.T, db *store.DB, k keys) {
	t.Helper()
	ctx := context.Background()
	for i, c := range []*secret.Cipher{k.before, k.before, k.onlyNew, k.stranger} {
		p := fmt.Sprintf("app%d", i)
		env := envstore.New(db, c)
		for _, v := range []string{"one", "two"} {
			if _, err := env.Save(ctx, p, []envstore.Entry{{Key: "A", Value: secret.New(p + v)}}, "test"); err != nil {
				t.Fatal(err)
			}
		}
		sec := p + "-ops-secret-0123456789"
		if err := ops.NewConfigStore(db, c).Set(p, ops.SetInput{Enabled: true, BaseURL: "http://web:8080", NewSecret: &sec}); err != nil {
			t.Fatal(err)
		}
		in := cfgstore.SaveInput{Name: "a.conf", RelPath: "a.conf", Template: p + " = {{hm.host}}\n", Bindings: []cfgfile.Binding{{Key: "host", Source: "app:slug"}}}
		if err := cfgstore.New(db, c).SaveConfigFile(ctx, p, in); err != nil {
			t.Fatal(err)
		}
		gs := gitstore.New(db, c)
		key := p + "-ssh-key"
		if err := gs.Save(ctx, gitstore.SaveInput{Project: p, RepoURL: "https://github.com/o/r.git", Ref: "refs/heads/main", BuildPolicy: "never", NewCred: &key, CredKind: "ssh", KnownHosts: p + " hosts"}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := gs.RotateWebhook(ctx, p); err != nil {
			t.Fatal(err)
		}
		if err := setupstore.New(db, c).Save(ctx, p, sandbox.ScriptSet{Script: "echo " + p, Trigger: sandbox.TriggerOnDemand}, false); err != nil {
			t.Fatal(err)
		}
		if err := alertstore.New(db, c).SaveChannel(ctx, p, "ntfy_managed", []byte(`{"topic":"`+p+`"}`)); err != nil {
			t.Fatal(err)
		}
	}
	if err := gitstore.New(db, k.before).SaveGitHubConn(ctx, "octo", "gho_token"); err != nil {
		t.Fatal(err)
	}
}

// snapshot is every stored value by column and key: the plaintext for a value under the old or new key,
// and the stored bytes for one under neither.
type snapshot struct {
	plain map[string]string
	raw   map[string][]byte
	old   int
}

func snap(t *testing.T, db *store.DB, k keys) snapshot {
	t.Helper()
	s := snapshot{plain: map[string]string{}, raw: map[string][]byte{}}
	for _, c := range columns {
		for key, v := range stored(t, db, c) {
			id := c.Table + "." + c.Value + "/" + key
			if pt, err := k.after.Open(v); err == nil {
				s.plain[id] = string(pt)
				if _, err := k.onlyNew.Open(v); err != nil {
					s.old++
				}
				continue
			}
			s.raw[id] = v
		}
	}
	return s
}

// check: every value that was under the old or new key opens with the new key alone to the same plaintext
// (sealed once, not lost), every value under neither key is byte for byte as it was, and no value is new.
func (s snapshot) check(t *testing.T, db *store.DB, k keys) {
	t.Helper()
	seen := 0
	for _, c := range columns {
		for key, v := range stored(t, db, c) {
			seen++
			id := c.Table + "." + c.Value + "/" + key
			if raw, ok := s.raw[id]; ok {
				if !bytes.Equal(v, raw) {
					t.Errorf("%s (under neither key) was rewritten", id)
				}
				continue
			}
			want, ok := s.plain[id]
			if !ok {
				t.Errorf("%s is new", id)
				continue
			}
			if pt, err := k.onlyNew.Open(v); err != nil || string(pt) != want {
				t.Errorf("%s: %q, %v with the new key alone; want %q", id, pt, err, want)
			}
		}
	}
	if seen != len(s.plain)+len(s.raw) {
		t.Errorf("%d values stored, had %d", seen, len(s.plain)+len(s.raw))
	}
}

// Stopped after any row (the context is cancelled; a crash leaves the same state: the open transaction
// is never committed) and run again, every value ends under the new key exactly once, and the counts of
// the two runs add up.
func TestColumnsStoppedAndRunAgain(t *testing.T) {
	k := newKeys(t)
	defer func(n int) { batchRows = n }(batchRows)
	batchRows = 3
	// 37 values in all: stopped after the last one, the last batch is not committed.
	for _, stopAfter := range []int{1, 2, 3, 4, 7, 10, 17, 25, 33, 37} {
		t.Run(fmt.Sprint(stopAfter), func(t *testing.T) {
			defer func() { afterRow = nil }()
			db := openDB(t)
			seedAll(t, db, k)
			s := snap(t, db, k)
			if s.old != 19 || len(s.raw) != 9 || len(s.plain) != 28 {
				t.Fatalf("seed: %d old, %d plain, %d raw", s.old, len(s.plain), len(s.raw))
			}

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			rows := 0
			afterRow = func(Column, any) {
				if rows++; rows == stopAfter {
					cancel()
				}
			}
			first, err := Columns(ctx, db, k.after)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("stopped run: %v, want context.Canceled", err)
			}
			afterRow = nil

			second := run(t, db, k.after)
			s.check(t, db, k)
			if got := first.Rekeyed() + second.Rekeyed(); got != s.old {
				t.Errorf("re-keyed %d + %d values, want %d in all", first.Rekeyed(), second.Rekeyed(), s.old)
			}
			if second.Unreadable() != len(s.raw) {
				t.Errorf("unreadable %d, want %d", second.Unreadable(), len(s.raw))
			}

			third := run(t, db, k.after)
			if third.Rekeyed() != 0 {
				t.Errorf("a third run re-keyed %d values", third.Rekeyed())
			}
			s.check(t, db, k)
		})
	}
}

// A value changed between its read and its write is not overwritten: it is read again, and the value
// found then is what gets re-keyed.
func TestColumnsChangedSinceRead(t *testing.T) {
	k := newKeys(t)
	cred := col("app_git", "cred_enc")
	setup := func(t *testing.T) *store.DB {
		db := openDB(t)
		tok := "token-read"
		if err := gitstore.New(db, k.before).Save(context.Background(), gitstore.SaveInput{Project: "shop", RepoURL: "https://github.com/o/r.git", Ref: "refs/heads/main", BuildPolicy: "never", NewCred: &tok, CredKind: "token"}); err != nil {
			t.Fatal(err)
		}
		return db
	}
	// change returns a beforeUpdate hook that, the first `times` times, stores a value sealed with c.
	change := func(t *testing.T, c *secret.Cipher, times int, plain string) (*[]byte, func(context.Context, *sql.Tx, Column, any)) {
		var last []byte
		n := 0
		return &last, func(ctx context.Context, tx *sql.Tx, col Column, key any) {
			if col != cred || n >= times {
				return
			}
			n++
			v, err := c.Seal([]byte(plain))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.ExecContext(ctx, `UPDATE app_git SET cred_enc = ? WHERE project = ?`, v, key); err != nil {
				t.Fatal(err)
			}
			last = v
		}
	}
	t.Cleanup(func() { beforeUpdate = nil })

	t.Run("to a value under the current key", func(t *testing.T) {
		db := setup(t)
		last, hook := change(t, k.onlyNew, 1, "token-new")
		beforeUpdate = hook
		res := run(t, db, k.after)
		beforeUpdate = nil
		if got := stored(t, db, cred)["shop"]; !bytes.Equal(got, *last) {
			t.Error("the changed value was overwritten")
		}
		if c := countOf(res, cred); c.Current != 1 || c.Rekeyed != 0 {
			t.Errorf("count %+v, want one current", c)
		}
	})
	t.Run("to a value under the previous key", func(t *testing.T) {
		db := setup(t)
		_, hook := change(t, k.before, 1, "token-changed")
		beforeUpdate = hook
		res := run(t, db, k.after)
		beforeUpdate = nil
		cr, err := gitstore.New(db, k.onlyNew).Creds(context.Background(), "shop")
		if err != nil || cr.Token != "token-changed" {
			t.Errorf("token %q, %v; want the changed value under the new key", cr.Token, err)
		}
		if c := countOf(res, cred); c.Rekeyed != 1 {
			t.Errorf("count %+v, want one re-keyed", c)
		}
	})
	t.Run("on every read", func(t *testing.T) {
		db := setup(t)
		_, hook := change(t, k.before, 1000, "token-changing")
		beforeUpdate = hook
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, err := Columns(ctx, db, k.after)
		beforeUpdate = nil
		if err == nil {
			t.Fatal("a value that changes on every read was reported done")
		}
	})
}

func TestResultTotals(t *testing.T) {
	r := Result{{Rekeyed: 2, Current: 1, Unreadable: 1}, {Rekeyed: 3, Unreadable: 4}}
	if r.Rekeyed() != 5 || r.Unreadable() != 5 {
		t.Errorf("Rekeyed %d Unreadable %d", r.Rekeyed(), r.Unreadable())
	}
}
