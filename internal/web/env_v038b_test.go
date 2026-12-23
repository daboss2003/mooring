package web

import (
	"context"
	"fmt"
	"maps"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/compose"
	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/secret"
)

// A line pasted by mistake: a URL with a password in it. compose.ParseEnvFile splits it at its first "=", so
// its "key" is the URL up to "?token", password included.
const (
	pastedURLLine       = "https://deploy:example-pass@db.example.com/x?token=abc"
	pastedURLSecretLine = "https://deploy:example-pass@db.example.com/y?dsn=" + envFakeURL
)

// The parts of a pasted URL line no refusal may show.
var pastedURLParts = []string{"example-pass", "deploy:", "db.example.com", "https://", "?token", "?dsn"}

// noPastedText fails when text shows any part of a pasted URL line.
func noPastedText(t *testing.T, what, text string) {
	t.Helper()
	for _, p := range pastedURLParts {
		if strings.Contains(text, p) {
			t.Errorf("%s shows %q of the pasted line: %q", what, p, text)
		}
	}
}

// allAuditText is every audit row's target and detail, one row a line.
func allAuditText(t *testing.T, e *testEnv) string {
	t.Helper()
	rows, err := e.srv.db.QueryContext(context.Background(), `SELECT action, target, detail FROM events ORDER BY seq`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var b strings.Builder
	for rows.Next() {
		var action, target, detail string
		if err := rows.Scan(&action, &target, &detail); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "%s %s %s\n", action, target, detail)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// envKeyLines finds each key on the line compose.ParseEnvFile reads it from: the same keys, the last line that
// sets each.
func TestEnvKeyLinesMatchesParseEnvFile(t *testing.T) {
	for name, c := range map[string]struct {
		text string
		want map[string]int
	}{
		"plain":       {"A=1\nB=2\n", map[string]int{"A": 1, "B": 2}},
		"comments":    {"# A=1\n\n  # B=2\nC=3", map[string]int{"C": 4}},
		"export":      {"export A=1\nexport  B = 2\nexportC=3", map[string]int{"A": 1, "B": 2, "exportC": 3}},
		"crlf":        {"A=1\r\n\r\nB=2\r\n", map[string]int{"A": 1, "B": 3}},
		"duplicate":   {"A=1\nB=2\nA=3\n", map[string]int{"A": 3, "B": 2}},
		"no key":      {"=1\n  =2\nnoequals\nA=1", map[string]int{"A": 4}},
		"spaces":      {"  A  =  1  \n\tB\t=2", map[string]int{"A": 1, "B": 2}},
		"pasted url":  {"A=1\n" + pastedURLLine + "\n", map[string]int{"A": 1, "https://deploy:example-pass@db.example.com/x?token": 2}},
		"long line":   {"A=1\nB=" + strings.Repeat("x", 1<<20) + "\nC=3", map[string]int{"A": 1}},
		"quoted":      {`A="1=2"` + "\nB='x'", map[string]int{"A": 1, "B": 2}},
		"empty value": {"A=\nB=  ", map[string]int{"A": 1, "B": 2}},
	} {
		got := envKeyLines([]byte(c.text))
		if fmt.Sprint(got) != fmt.Sprint(c.want) {
			t.Errorf("%s: envKeyLines = %v, want %v", name, got, c.want)
		}
		parsed := compose.ParseEnvFile([]byte(c.text))
		if len(parsed) != len(got) {
			t.Errorf("%s: ParseEnvFile keys %d, envKeyLines %d", name, len(parsed), len(got))
		}
		for k := range parsed {
			if _, ok := got[k]; !ok {
				t.Errorf("%s: ParseEnvFile key %q has no line", name, k)
			}
		}
	}
	// Random texts over the characters the rules turn on: the same keys as ParseEnvFile, every time.
	rng := rand.New(rand.NewSource(1))
	alphabet := []byte("AB=#\n\r \texport")
	for i := 0; i < 5000; i++ {
		b := make([]byte, rng.Intn(80))
		for j := range b {
			b[j] = alphabet[rng.Intn(len(alphabet))]
		}
		keys, lineKeys := slices.Sorted(maps.Keys(compose.ParseEnvFile(b))), slices.Sorted(maps.Keys(envKeyLines(b)))
		if !slices.Equal(keys, lineKeys) {
			t.Fatalf("text %q: ParseEnvFile keys %q, envKeyLines keys %q", b, keys, lineKeys)
		}
	}
}

// The bulk edit's refusal names lines only, never a key: not a variable name either (owner's decision,
// 2026-12-22, which replaced "a variable name is named").
func TestPastedSecretTextNamesLineNotText(t *testing.T) {
	text := "DATABASE_URL=" + envFakeURL + "\n" + pastedURLSecretLine + "\n"
	keys := pastedSecretKeys(nil, compose.ParseEnvFile([]byte(text)))
	if len(keys) != 2 {
		t.Fatalf("flagged %d keys, want 2", len(keys))
	}
	got := pastedSecretText(keys, envKeyLines([]byte(text)))
	noPastedText(t, "the refusal", got)
	if want := "nothing saved: the values on lines 1, 2 look like secrets"; !strings.HasPrefix(got, want) || strings.Contains(got, "DATABASE_URL") {
		t.Errorf("refusal %q, want it to start %q", got, want)
	}
	one := pastedSecretText([]string{"https://deploy:example-pass@db.example.com/y?dsn"}, map[string]int{"https://deploy:example-pass@db.example.com/y?dsn": 7})
	noPastedText(t, "the refusal", one)
	if want := "nothing saved: the value on line 7 looks like a secret"; !strings.HasPrefix(one, want) {
		t.Errorf("refusal %q, want it to start %q", one, want)
	}
	// A key with no line (never the case for a key of the text): still not shown.
	none := pastedSecretText([]string{"https://deploy:example-pass@db.example.com/z?a"}, nil)
	noPastedText(t, "the refusal", none)
	if want := "nothing saved: the value on a line looks like a secret"; !strings.HasPrefix(none, want) {
		t.Errorf("refusal %q, want it to start %q", none, want)
	}
	// Nor a variable name.
	long := strings.Repeat("K", 200)
	if got := pastedSecretText([]string{long, "LOG_LEVEL"}, map[string]int{long: 3, "LOG_LEVEL": 1}); strings.Contains(got, "KKK") || strings.Contains(got, "LOG_LEVEL") || !strings.Contains(got, "lines 1, 3") {
		t.Errorf("names: %q", got)
	}
}

// A line pasted into the bulk edit that is not a variable assignment (a URL with a password in it) is refused
// by its line number: neither the 422 nor any audit row shows its text, and nothing is saved.
func TestEnvBulkReplaceNeverEchoesPastedLine(t *testing.T) {
	ce := newEnvCheckEnv(t, envstore.Entry{Key: "LOG_LEVEL", Value: secret.New("info")})
	for name, c := range map[string]struct{ text, want string }{
		"plain value":   {"LOG_LEVEL=debug\n" + pastedURLLine + "\n", "invalid env: the key on line 2 is invalid (use letters, digits, underscore; not starting with a digit)"},
		"secret value":  {"LOG_LEVEL=debug\n\n" + pastedURLSecretLine, "invalid env: the key on line 3 is invalid"},
		"two lines":     {pastedURLLine + "\nA=1\n" + pastedURLSecretLine + "\n", "invalid env: the keys on lines 1, 3 are invalid"},
		"with a secret": {"DATABASE_URL=" + envFakeURL + "\n" + pastedURLLine, "invalid env: the key on line 2 is invalid"},
	} {
		resp, body := ce.bulk(t, c.text)
		if resp.StatusCode != http.StatusUnprocessableEntity {
			t.Errorf("%s: status %d %q, want 422", name, resp.StatusCode, body)
			continue
		}
		if !strings.Contains(body, c.want) {
			t.Errorf("%s: body %q, want %q", name, body, c.want)
		}
		noPastedText(t, name+": the 422", body)
		if strings.Contains(body, "example-pass") {
			t.Errorf("%s: the body shows a value: %q", name, body)
		}
	}
	if v := ce.version(t); v != 1 {
		t.Errorf("a refused bulk edit was saved: version %d", v)
	}
	noPastedText(t, "the audit log", allAuditText(t, ce.testEnv))
	// Many bad lines: the first ten are named, then how many more.
	var many strings.Builder
	for i := 0; i < 25; i++ {
		fmt.Fprintf(&many, "https://deploy:example-pass@db.example.com/%d?token=abc\n", i)
	}
	resp, body := ce.bulk(t, many.String())
	if want := "the keys on lines 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 and 15 more are invalid"; resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, want) {
		t.Errorf("25 bad lines: %d %q, want %q", resp.StatusCode, body, want)
	}
	// A valid name that only fails the secret check is named by its line too (owner's decision, 2026-12-22).
	resp, body = ce.bulk(t, "DATABASE_URL="+envFakeURL)
	if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, "the value on line 1 looks like a secret") || strings.Contains(body, "DATABASE_URL") {
		t.Errorf("valid name: %d %q", resp.StatusCode, body)
	}
}

// The import's refusal of a key the import's rule refuses names its line only: a lower-case variable name too
// (owner's decision, 2026-12-22, which replaced "lower-case names are still named"), and every such line.
func TestEnvImportNeverEchoesPastedLine(t *testing.T) {
	ce := newEnvCheckEnv(t, envstore.Entry{Key: "A", Value: secret.New("1")})
	for name, c := range map[string]struct{ text, want string }{
		"one line":  {"A=2\nB=3\n" + pastedURLLine + "\n", "import rejected: env key on line 3 is invalid (must match ^[A-Z_][A-Z0-9_]*$)"},
		"two lines": {pastedURLSecretLine + "\nB=3\n" + pastedURLLine + "\nlower=1\n", "import rejected: env keys on lines 1, 3, 4 are invalid (must match ^[A-Z_][A-Z0-9_]*$)"},
	} {
		resp, body := ce.importFile(t, c.text, nil)
		if resp.StatusCode != http.StatusUnprocessableEntity {
			t.Errorf("%s: status %d %q, want 422", name, resp.StatusCode, body)
			continue
		}
		if !strings.Contains(body, c.want) {
			t.Errorf("%s: body %q, want %q", name, body, c.want)
		}
		noPastedText(t, name+": the 422", body)
	}
	resp, body := ce.importFile(t, "A=2\nlower_key=1\n", nil)
	if want := `import rejected: env key on line 2 is invalid (must match ^[A-Z_][A-Z0-9_]*$)`; resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, want) || strings.Contains(body, "lower_key") {
		t.Errorf("lower-case name: %d %q, want %q", resp.StatusCode, body, want)
	}
	if v := ce.version(t); v != 1 {
		t.Errorf("a refused import was saved: version %d", v)
	}
	noPastedText(t, "the audit log", allAuditText(t, ce.testEnv))
}

// The single Secret and Add forms refuse a key that is not a variable name without showing it.
func TestEnvSingleFormsNeverEchoBadKey(t *testing.T) {
	ce := newEnvCheckEnv(t, envstore.Entry{Key: "A", Value: secret.New("1")})
	badKey := "https://deploy:example-pass@db.example.com/x?token"
	for _, path := range []string{"/apps/shop/env/secret", "/apps/shop/env/literal"} {
		resp := ce.req(t, "POST", path, "127.0.0.1:1", map[string]string{"Origin": "https://example.com"}, ce.cookies,
			url.Values{"key": {badKey}, "value": {"abc"}, "csrf_token": {ce.csrf}})
		body := readBody(resp)
		if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, "invalid key: must match [A-Za-z_][A-Za-z0-9_]*") {
			t.Errorf("%s: %d %q, want 422 invalid key", path, resp.StatusCode, body)
		}
		noPastedText(t, path+": the 422", body)
	}
	if v := ce.version(t); v != 1 {
		t.Errorf("a refused single edit was saved: version %d", v)
	}
	noPastedText(t, "the audit log", allAuditText(t, ce.testEnv))
}

// A change the store refuses for a key that is not a variable name (its error quotes the key) is answered
// without the key, whichever handler made the change.
func TestEnvSaveBadKeyNotEchoed(t *testing.T) {
	ce := newEnvCheckEnv(t, envstore.Entry{Key: "A", Value: secret.New("1")})
	r := httptest.NewRequest("POST", "/apps/shop/env", nil)
	w := httptest.NewRecorder()
	saved, ok := ce.srv.saveEnv(w, r, "shop", func(cur []envstore.Entry) ([]envstore.Entry, bool) {
		return append(cur, envstore.Entry{Key: "https://deploy:example-pass@db.example.com/x?token", Value: secret.New("abc")}), true
	})
	if saved || ok {
		t.Fatalf("saveEnv = saved %v ok %v, want refused", saved, ok)
	}
	body := w.Body.String()
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(body, "invalid env: envstore: invalid key (use letters, digits, underscore; not starting with a digit)") {
		t.Errorf("answer %d %q", w.Code, body)
	}
	noPastedText(t, "the 422", body)
}
