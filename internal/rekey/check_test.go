package rekey

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/alertstore"
	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/gitstore"
	"github.com/daboss2003/mooring/internal/secret"
	"github.com/daboss2003/mooring/internal/store"
)

// dump is every row of every table, as stored: for "writes nothing" checks.
func dump(t *testing.T, db *store.DB) string {
	t.Helper()
	var tables []string
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, n)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	_ = rows.Close()
	var b strings.Builder
	for _, tb := range tables {
		rows, err := db.Query(`SELECT * FROM ` + tb + ` ORDER BY 1`)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(&b, "%s %x\n", tb, fmt.Sprint(vals...))
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		_ = rows.Close()
	}
	return b.String()
}

// check runs Check under a deadline (a statement run while rows are open waits for it).
func check(t *testing.T, db *store.DB, c *secret.Cipher) []Unopened {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	got, err := Check(ctx, db, c)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	return got
}

// unopenedText is got as "table.value owner[ older]" lines, sorted.
func unopenedText(got []Unopened) string {
	var out []string
	for _, u := range got {
		s := u.Table + "." + u.Value + " " + u.Owner
		if u.Older {
			s += " older"
		}
		out = append(out, s)
	}
	sort.Strings(out)
	return strings.Join(out, "\n")
}

// Check reports every value that does not open under the cipher's current key, with whose it is and
// whether it is an older environment version; a value that opens only under the cipher's previous key
// is one of them. It writes nothing, also with a previous key set (Columns would seal those again).
func TestCheckFindsWhatTheCurrentKeyDoesNotOpen(t *testing.T) {
	k := newKeys(t)
	db := openDB(t)
	seedAll(t, db, k) // app0, app1 and the GitHub connection under the old key; app2 the new; app3 neither
	// app2's environment gets a newest version under the old key: its older versions open, the newest not.
	if _, err := envstore.New(db, k.before).Save(context.Background(), "app2", []envstore.Entry{{Key: "A", Value: secret.New("three")}}, "test"); err != nil {
		t.Fatal(err)
	}
	before := dump(t, db)

	for _, c := range []*secret.Cipher{k.onlyNew, k.after} {
		got := check(t, db, c)
		var want []string
		for _, app := range []string{"app0", "app1", "app3"} {
			want = append(want,
				"app_ops.secret_enc "+app,
				"env_blobs.blob_enc "+app, "env_blobs.blob_enc "+app+" older",
				"app_config_files.template_enc "+app,
				"app_git.cred_enc "+app, "app_git.known_hosts_enc "+app, "app_git.webhook_secret_enc "+app,
				"setup_scripts.script_enc "+app,
				"alert_channels.config_enc "+app)
		}
		want = append(want, "env_blobs.blob_enc app2", "github_connection.token_enc "+GitHubConnection)
		sort.Strings(want)
		if g := unopenedText(got); g != strings.Join(want, "\n") {
			t.Errorf("previous key set %v:\n%s\nwant\n%s", c.HasPrevious(), g, strings.Join(want, "\n"))
		}
		if after := dump(t, db); after != before {
			t.Fatalf("Check wrote to the database (previous key set %v)", c.HasPrevious())
		}
	}

	if got := check(t, openDB(t), k.onlyNew); len(got) != 0 {
		t.Errorf("an empty database: %v", got)
	}
}

// NULL and empty values are no values; a value deleted between the listing and its read is skipped.
func TestCheckSkipsNoValue(t *testing.T) {
	k := newKeys(t)
	db := openDB(t)
	if err := gitstore.New(db, k.before).Save(context.Background(), gitstore.SaveInput{Project: "shop", RepoURL: "https://github.com/o/r.git", Ref: "refs/heads/main", BuildPolicy: "never"}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO app_ops(project, secret_enc) VALUES('blog', X'')`); err != nil {
		t.Fatal(err)
	}
	if got := check(t, db, k.onlyNew); len(got) != 0 {
		t.Errorf("no value: %v", got)
	}
}

// Holders lists, per table, whose values the database holds: names only, sorted, every table once
// (app_git's three columns together), tables without a value left out.
func TestHolders(t *testing.T) {
	k := newKeys(t)
	db := openDB(t)
	if got, err := Holders(context.Background(), db); err != nil || len(got) != 0 {
		t.Fatalf("an empty database: %v, %v", got, err)
	}
	seedAll(t, db, k)
	// A repository without a credential, and an alert channel name with a space.
	if err := gitstore.New(db, k.onlyNew).Save(context.Background(), gitstore.SaveInput{Project: "zzz", RepoURL: "https://github.com/o/r.git", Ref: "refs/heads/main", BuildPolicy: "never"}); err != nil {
		t.Fatal(err)
	}
	if err := alertstore.New(db, k.onlyNew).SaveChannel(context.Background(), "on call", "ntfy_managed", []byte(`{"topic":"oncall"}`)); err != nil {
		t.Fatal(err)
	}
	before := dump(t, db)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	got, err := Holders(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	apps := []string{"app0", "app1", "app2", "app3"}
	want := []Holder{
		{"app_ops", owners["app_ops"].what, apps},
		{"env_blobs", owners["env_blobs"].what, apps},
		{"app_config_files", owners["app_config_files"].what, apps},
		{"app_git", owners["app_git"].what, apps}, // zzz has no value
		{"setup_scripts", owners["setup_scripts"].what, apps},
		{"alert_channels", owners["alert_channels"].what, append(slices.Clone(apps), "on call")},
		{"github_connection", owners["github_connection"].what, []string{GitHubConnection}},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("Holders:\n%v\nwant\n%v", got, want)
	}
	if dump(t, db) != before {
		t.Error("Holders wrote to the database")
	}
}

// Every table of columns says whose its values are, through a column the table has (a new encrypted
// column can't be left out of the list of values to change after a leak), and says what they are.
func TestEveryEncryptedTableHasAnOwner(t *testing.T) {
	db := openDB(t)
	tables := map[string]bool{}
	for _, c := range columns {
		tables[c.Table] = true
		o, ok := owners[c.Table]
		if !ok {
			t.Errorf("%s holds encrypted values but has no entry in owners", c.Table)
			continue
		}
		if o.what == "" {
			t.Errorf("%s: owners does not say what its values are", c.Table)
		}
		if o.column == "" {
			if c.Table != "github_connection" {
				t.Errorf("%s: only github_connection may name no owner column", c.Table)
			}
			continue
		}
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`, c.Table, o.column).Scan(&n); err != nil || n != 1 {
			t.Errorf("%s has no column %s (%v)", c.Table, o.column, err)
		}
	}
	for tb := range owners {
		if !tables[tb] {
			t.Errorf("owners lists %s, which holds no encrypted column", tb)
		}
	}
}
