package builder

import (
	"strings"
	"testing"
)

// The .dockerignore rules as BuildKit applies them when it sends the build context (moby/patternmatcher
// ignorefile.ReadAll + New + MatchesUsingParentResults, and tonistiigi/fsutil's walk, which skips an
// excluded directory unless an exception could re-include something in it).
func TestDockerignoreMatcherTable(t *testing.T) {
	for _, c := range []struct {
		name     string
		ignore   string
		excluded []string
		kept     []string
	}{
		{name: "comment", ignore: "#.env\n# db.sql\n", kept: []string{".env", "db.sql"}},
		{name: "comment only in column one", ignore: " #x\n", excluded: []string{"#x"}, kept: []string{".env"}},
		{name: "blank lines and white space", ignore: "\n   \n  .env  \n\t\n", excluded: []string{".env"}, kept: []string{"db.sql"}},
		{name: "no final newline", ignore: ".env", excluded: []string{".env"}},
		{name: "CRLF", ignore: ".env\r\ndb.sql\r\n", excluded: []string{".env", "db.sql"}},
		{name: "byte order mark", ignore: "\xef\xbb\xbf.env\n", excluded: []string{".env"}},
		{name: "leading slash", ignore: "/.env\n", excluded: []string{".env"}, kept: []string{"a/.env"}},
		{name: "leading dot slash", ignore: "./db.sql\n", excluded: []string{"db.sql"}, kept: []string{"a/db.sql"}},
		{name: "case matters", ignore: ".ENV\n", kept: []string{".env"}},
		{name: "star is one segment", ignore: "*.sql\n", excluded: []string{"db.sql"}, kept: []string{"a/db.sql", "db.sql.gz", "dbxsql"}},
		{name: "regexp characters are literal", ignore: "a+b(1)*\n", excluded: []string{"a+b(1).sql"}, kept: []string{"aab1.sql", "ab1"}},
		{name: "double star any depth", ignore: "**/*.sql\n", excluded: []string{"db.sql", "a/db.sql", "a/b/c/db.sql"}, kept: []string{"db.sqlx", "a/db.sql.gz"}},
		{name: "double star in the middle", ignore: "a/**/x.pem\n", excluded: []string{"a/x.pem", "a/b/x.pem", "a/b/c/x.pem"}, kept: []string{"b/a/x.pem", "ax.pem"}},
		{name: "double star at the end", ignore: "keys/**\n", excluded: []string{"keys/a.pem", "keys/b/c.pem"}, kept: []string{"keys.pem"}},
		{name: "double star suffix", ignore: "**/.env\n", excluded: []string{".env", "a/b/.env"}, kept: []string{"a/x.env", ".envrc"}},
		{name: "directory excludes what is under it", ignore: "secrets\n", excluded: []string{"secrets/a.pem", "secrets/b/c/.env"}, kept: []string{"a/secrets.pem", "notsecrets/x.pem", "secretsx"}},
		{name: "trailing slash", ignore: "secrets/\n", excluded: []string{"secrets/a.pem"}, kept: []string{"a/secrets/x.pem"}},
		{name: "nested directory", ignore: "public/private\n", excluded: []string{"public/private/a.env"}, kept: []string{"public/a.env", "private/a.env"}},
		{name: "question mark", ignore: ".en?\n", excluded: []string{".env"}, kept: []string{".env.local", "a/.env"}},
		{name: "character class", ignore: "db[0-9].sql\n", excluded: []string{"db1.sql"}, kept: []string{"dbx.sql"}},
		{name: "escaped star", ignore: "\\*.sql\n", excluded: []string{"*.sql"}, kept: []string{"a.sql"}},
		{name: "dot dot never matches", ignore: "../.env\n", kept: []string{".env"}},
		{name: "exception, the last match wins", ignore: ".env*\n!.env.production\n", excluded: []string{".env", ".env.local"}, kept: []string{".env.production"}},
		{name: "exception then excluded again", ignore: ".env*\n!.env.production\n.env.production\n", excluded: []string{".env.production"}},
		{name: "exception first changes nothing", ignore: "!.env\n.env\n", excluded: []string{".env"}},
		{name: "exception with a leading slash", ignore: "*.sql\n!/keep.sql\n", excluded: []string{"db.sql"}, kept: []string{"keep.sql"}},
		{name: "exception inside an excluded directory", ignore: "public\n!public/keep.env\n", excluded: []string{"public/other.env"}, kept: []string{"public/keep.env"}},
		{name: "exception that can't reach into the directory", ignore: "secrets\n!keep.env\n", excluded: []string{"secrets/keep.env"}, kept: []string{"keep.env"}},
		{name: "wildcard exception reaches into the directory", ignore: "docs\n!**/*.md\n", excluded: []string{"docs/a.env"}, kept: []string{"docs/a.md", "docs/b/c.md"}},
		{name: "wildcard exception of one segment", ignore: "docs\n!*.md\n", excluded: []string{"docs/a.md"}, kept: []string{"a.md"}},
		// fsutil cuts /** then /* off an exception before it looks for a wildcard, so `!public/*/**` counts as
		// naming only public: public/a is never entered, although the exception matches what is in it.
		{name: "exception with a wildcard segment before /**", ignore: "public\n!public/*/**\n", excluded: []string{"public/a/.env", "public/x.sql"}},
		{name: "exception with /** only", ignore: "public\n!public/a/**\n", excluded: []string{"public/b/.env"}, kept: []string{"public/a/.env", "public/a/b/x.sql"}},
		{name: "everything but one folder", ignore: "*\n!public\n", excluded: []string{".env", "db.sql", "src/.env"}, kept: []string{"public/.env", "public/a/db.sql"}},
		{name: "everything but a nested folder", ignore: "*\n!public/site\n", excluded: []string{"public/other.env", "x.sql"}, kept: []string{"public/site/.env"}},
		// BuildKit decides a path from its parent directory's results: a trailing `.mooring` alone lets
		// .mooring/secrets/* through after `!.mooring/secrets` (reproduced with real builds; see
		// mooringIgnoreLines in internal/web), `.mooring/**` keeps it out.
		{name: "parent results", ignore: ".mooring\n!.mooring/secrets\n.mooring\n", kept: []string{".mooring/secrets/x"}, excluded: []string{".mooring/other"}},
		{name: "parent results, Mooring's lines", ignore: ".mooring\n!.mooring/secrets\n.mooring\n.mooring/**\n", excluded: []string{".mooring/secrets/x", ".mooring/other"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			d, err := parseDockerignore([]byte(c.ignore))
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range c.excluded {
				if got, err := d.excluded(p); err != nil || !got {
					t.Errorf("%q: excluded = %v, %v; want excluded", p, got, err)
				}
			}
			for _, p := range c.kept {
				if got, err := d.excluded(p); err != nil || got {
					t.Errorf("%q: excluded = %v, %v; want kept", p, got, err)
				}
			}
		})
	}
}

// A file Docker refuses to read is an error here too: what the build sends can't be told.
func TestDockerignoreRefusesWhatDockerRefuses(t *testing.T) {
	for name, ignore := range map[string]string{
		"lone exclamation mark": "!\n",
		"bad class":             "[\n",
		"bad exception":         "a\n![\n",
		"line over 64 KiB":      strings.Repeat("a", 70<<10) + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseDockerignore([]byte(ignore)); err == nil {
				t.Fatal("want an error")
			}
		})
	}
	// A pattern that is valid for filepath.Match but not once turned into a regular expression fails when
	// it is first used, as Docker's does.
	d, err := parseDockerignore([]byte("\\q\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.excluded("x"); err == nil {
		t.Fatal("want the pattern's error at its first use")
	}
}
