package web

import (
	"fmt"
	"math/rand"
	"net/http"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/envimport"
	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/secret"
)

// A line that is a bare base64 token with "=" padding: compose.ParseEnvFile splits it at the first "=" into a
// "key" that passes the store's name rule. (It decodes to "secrettokenValue1234567890".)
const pastedTokenLine = "c2VjcmV0dG9rZW5WYWx1ZTEyMzQ1Njc4OTA==" // gitleaks:allow — base64 of a placeholder, not a credential

// pastedTokenKey is pastedTokenLine's "key".
const pastedTokenKey = "c2VjcmV0dG9rZW5WYWx1ZTEyMzQ1Njc4OTA" // gitleaks:allow — base64 of a placeholder, not a credential

// looksLikeCredentialKey: 24 characters or more with a lower-case letter, an upper-case letter and a digit and
// no underscore, or 32 hex digits or more.
func TestLooksLikeCredentialKey(t *testing.T) {
	for key, want := range map[string]bool{
		pastedTokenKey:                             true,
		"aB3defghijklmnopqrstuvwx":                 true, // 24: the shortest
		"ab+CD/ef12ghIJklMNopQRst":                 true, // other characters don't matter
		"0123456789abcdef0123456789abcdef":         true, // 32 hex
		"0123456789ABCDEF0123456789ABCDEF":         true,
		"deadbeefDEADBEEF0123456789abcdef01234567": true,
		"ABCDEF0123456789ABCDEF0123456789":         true, // hex that passes the import's own rule
		"S3BucketNameForUserUploads":               true, // a false positive the owner accepted: long CamelCase with a digit
		"MZXW6YTBOI2DMNZQGEZDGNBVGY3TQOJQ":         true, // base32 (a TOTP seed's shape)
		"ABCDEFGHIJKLMNOPQRSTUVW2":                 true, // base32, 24: the shortest

		"ABCDEFGHIJKLMNOPQRSTUV2":   false, // base32, 23
		"ABCDEFGHIJKLMNOPQRSTUVWX":  false, // capitals only, no digit
		"ABCDEFGHIJKLMNOPQRSTUVW8":  false, // 8 is not a base32 digit
		"MAX_CONNECTIONS_PER_HOST2": false, // an underscore

		"aB3defghijklmnopqrstuvw":                          false, // 23
		"c2VjcmV0dG9rZW5_WYWx1ZTEyMzQ1Njc4OTA":             false, // an underscore
		"DatabaseConnectionStringForReplica":               false, // no digit
		"c2vjcmv0dg9rzw5wywx1zteymzq1njc4ota":              false, // no upper-case letter
		"C2VJCMV0DG9RZW5WYWX1ZTEYMZQ1NJC4OTA":              false, // no lower-case letter
		"0123456789abcdef0123456789abcde":                  false, // 31 hex
		"0123456789abcdef0123456789abcdeg":                 false, // not all hex, no upper-case letter
		"DATABASE_URL":                                     false,
		"NEXT_PUBLIC_API_BASE_URL_FOR_THE_MOBILE_APP_V2":   false,
		"nextPublicApiBaseUrl_forTheMobileApp2":            false,
		"":                                                 false,
		"https://deploy:example-pass@db.example.com/x?tok": false, // no upper-case letter: refused as invalid instead
	} {
		if got := looksLikeCredentialKey(key); got != want {
			t.Errorf("looksLikeCredentialKey(%q) = %v, want %v", key, got, want)
		}
	}
}

// The bulk edit refuses a line whose key looks like a credential, by its line: the token is neither shown nor
// saved as a variable name.
func TestEnvBulkRefusesCredentialKey(t *testing.T) {
	ce := newEnvCheckEnv(t, envstore.Entry{Key: "A", Value: secret.New("1")})
	for name, c := range map[string]struct{ text, want string }{
		"one":  {"A=2\n" + pastedTokenLine + "\n", "invalid env: the key on line 2 looks like a credential, not a variable name — write it as NAME=value\n"},
		"two":  {pastedTokenLine + "\nA=2\n\n0123456789abcdef0123456789abcdef=\n", "invalid env: the keys on lines 1, 4 look like credentials, not variable names — write them as NAME=value\n"},
		"same": {pastedTokenLine + "\nA=2\n" + pastedTokenLine + "\n", "invalid env: the keys on lines 1, 3 look like credentials, not variable names — write them as NAME=value\n"},
		// A line both rules refuse is named as a credential.
		"bad name too": {"A=2\nab+CD/ef12ghIJklMNopQRst=1\n", "invalid env: the key on line 2 looks like a credential, not a variable name — write it as NAME=value\n"},
	} {
		resp, body := ce.bulk(t, c.text)
		if resp.StatusCode != http.StatusUnprocessableEntity || body != c.want {
			t.Errorf("%s: %d %q, want 422 %q", name, resp.StatusCode, body, c.want)
		}
		if strings.Contains(body, pastedTokenKey[:12]) || strings.Contains(body, "0123456789abcdef") {
			t.Errorf("%s: the refusal shows the token: %q", name, body)
		}
	}
	if v := ce.version(t); v != 1 {
		t.Errorf("a refused bulk edit was saved: version %d", v)
	}
	if page := ce.page(t); strings.Contains(page, pastedTokenKey) {
		t.Errorf("the token is shown on the page")
	}
}

// A stored name that looks like a credential (saved before the check, or a long CamelCase name) doesn't block a
// bulk edit that keeps it, with its value changed too; the same kind of name added new is refused. The import
// checks every line: it always adds.
func TestEnvBulkKeepsStoredCredentialLikeName(t *testing.T) {
	const stored, added = "S3BucketNameForUserUploads1x", "S3BucketNameForUserUploads2x"
	ce := newEnvCheckEnv(t,
		envstore.Entry{Key: stored, Value: secret.New("uploads")},
		envstore.Entry{Key: "LOG_LEVEL", Value: secret.New("info")})
	if resp, body := ce.bulk(t, stored+"=uploads\nLOG_LEVEL=debug\n"); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("bulk edit keeping %s: %d %q, want 303", stored, resp.StatusCode, body)
	}
	if resp, body := ce.bulk(t, "LOG_LEVEL=debug\n"+stored+"=other-bucket\n"); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("bulk edit changing %s's value: %d %q, want 303", stored, resp.StatusCode, body)
	}
	if got := storedEnv(t, ce.testEnv, "shop")[stored]; got != (envValue{"other-bucket", false}) {
		t.Errorf("%s = %+v", stored, got)
	}
	v := ce.version(t)
	resp, body := ce.bulk(t, stored+"=other-bucket\nLOG_LEVEL=debug\n"+added+"=1\n")
	if want := "invalid env: the key on line 3 looks like a credential, not a variable name — write it as NAME=value\n"; resp.StatusCode != http.StatusUnprocessableEntity || body != want {
		t.Errorf("bulk edit adding %s: %d %q, want 422 %q", added, resp.StatusCode, body, want)
	}
	if got := ce.version(t); got != v {
		t.Errorf("a refused bulk edit was saved: version %d, want %d", got, v)
	}
	resp, body = ce.importFile(t, stored+"=uploads\n", nil)
	if want := "import rejected: the key on line 1 looks like a credential, not a variable name — write it as NAME=value\n"; resp.StatusCode != http.StatusUnprocessableEntity || body != want {
		t.Errorf("import of the stored name: %d %q, want 422 %q", resp.StatusCode, body, want)
	}
}

// A bulk edit line whose key is a stored secret's (the store would refuse the duplicate and quote the key) is
// refused by its line.
func TestEnvBulkSecretKeyLineNamesLine(t *testing.T) {
	ce := newEnvCheckEnv(t,
		envstore.Entry{Key: "LOG_LEVEL", Value: secret.New("info")},
		envstore.Entry{Key: "API_TOKEN", Value: secret.New("stored-token-value"), Secret: true},
		envstore.Entry{Key: "SESSION_KEY", Value: secret.New("stored-session-value"), Secret: true})
	for name, c := range map[string]struct{ text, want string }{
		"one": {"LOG_LEVEL=debug\nAPI_TOKEN=plain\n", "invalid env: the key on line 2 is already a secret — set it under Secrets, or remove the secret first\n"},
		"two": {"SESSION_KEY=x\nLOG_LEVEL=debug\nAPI_TOKEN=plain\n", "invalid env: the keys on lines 1, 3 are already secrets — set them under Secrets, or remove the secrets first\n"},
	} {
		resp, body := ce.bulk(t, c.text)
		if resp.StatusCode != http.StatusUnprocessableEntity || body != c.want {
			t.Errorf("%s: %d %q, want 422 %q", name, resp.StatusCode, body, c.want)
		}
	}
	if v := ce.version(t); v != 1 {
		t.Errorf("a refused bulk edit was saved: version %d", v)
	}
}

// The import refuses a line whose key looks like a credential, by its line, a hex one that passes the import's
// own name rule too.
func TestEnvImportRefusesCredentialKey(t *testing.T) {
	ce := newEnvCheckEnv(t, envstore.Entry{Key: "A", Value: secret.New("1")})
	for name, c := range map[string]struct{ text, want string }{
		"one":       {"A=2\n" + pastedTokenLine + "\n", "import rejected: the key on line 2 looks like a credential, not a variable name — write it as NAME=value\n"},
		"upper hex": {"A=2\nABCDEF0123456789ABCDEF0123456789=1\n", "import rejected: the key on line 2 looks like a credential, not a variable name — write it as NAME=value\n"},
		"two":       {pastedTokenLine + "\nlower=1\nABCDEF0123456789ABCDEF0123456789=\n", "import rejected: the keys on lines 1, 3 look like credentials, not variable names — write them as NAME=value\n"},
	} {
		resp, body := ce.importFile(t, c.text, nil)
		if resp.StatusCode != http.StatusUnprocessableEntity || body != c.want {
			t.Errorf("%s: %d %q, want 422 %q", name, resp.StatusCode, body, c.want)
		}
		if strings.Contains(body, pastedTokenKey[:12]) || strings.Contains(body, "ABCDEF0123") {
			t.Errorf("%s: the refusal shows the token: %q", name, body)
		}
	}
	if v := ce.version(t); v != 1 {
		t.Errorf("a refused import was saved: version %d", v)
	}
	if page := ce.page(t); strings.Contains(page, "ABCDEF0123456789") {
		t.Errorf("the hex key was imported")
	}
}

// The import's refusal of key names lists every line whose key fails the import's rule (^[A-Z_][A-Z0-9_]*$),
// lower-case names and lines set twice included, by line only; so does the bulk edit's for the store's rule.
func TestEnvRefusalsListEveryBadLine(t *testing.T) {
	ce := newEnvCheckEnv(t, envstore.Entry{Key: "A", Value: secret.New("1")})
	resp, body := ce.importFile(t, "lower=1\nA=2\n"+pastedURLLine+"\nMixed_Case=3\nlower=4\nB=5\n", nil)
	if want := "import rejected: env keys on lines 1, 3, 4, 5 are invalid (must match ^[A-Z_][A-Z0-9_]*$)\n"; resp.StatusCode != http.StatusUnprocessableEntity || body != want {
		t.Errorf("import: %d %q, want 422 %q", resp.StatusCode, body, want)
	}
	resp, body = ce.importFile(t, "A=2\nlower_key=1\n", nil)
	if want := "import rejected: env key on line 2 is invalid (must match ^[A-Z_][A-Z0-9_]*$)\n"; resp.StatusCode != http.StatusUnprocessableEntity || body != want {
		t.Errorf("import, one lower-case name: %d %q, want 422 %q", resp.StatusCode, body, want)
	}
	resp, body = ce.bulk(t, pastedURLLine+"\nA=2\n"+pastedURLLine+"\nlower=1\n")
	if want := "invalid env: the keys on lines 1, 3 are invalid (use letters, digits, underscore; not starting with a digit)\n"; resp.StatusCode != http.StatusUnprocessableEntity || body != want {
		t.Errorf("bulk: %d %q, want 422 %q", resp.StatusCode, body, want)
	}
	if v := ce.version(t); v != 1 {
		t.Errorf("a refused change was saved: version %d", v)
	}
}

// The bulk edit's refusal of values that look like secrets names their lines, never the keys.
func TestEnvBulkSecretRefusalNamesLines(t *testing.T) {
	ce := newEnvCheckEnv(t, envstore.Entry{Key: "LOG_LEVEL", Value: secret.New("info")})
	for name, c := range map[string]struct{ text, want string }{
		"one": {"LOG_LEVEL=debug\nDATABASE_URL=" + envFakeURL, "nothing saved: the value on line 2 looks like a secret (a token, a key, or a URL with a password in it). Add it under Secrets instead, so it is stored encrypted and shown masked.\n"},
		"two": {"QUEUE_URL=" + envFakeURLTwo + "\nLOG_LEVEL=debug\nDATABASE_URL=" + envFakeURL, "nothing saved: the values on lines 1, 3 look like secrets (a token, a key, or a URL with a password in it). Add them under Secrets instead, so they are stored encrypted and shown masked.\n"},
	} {
		resp, body := ce.bulk(t, c.text)
		if resp.StatusCode != http.StatusUnprocessableEntity || body != c.want {
			t.Errorf("%s: %d %q, want 422 %q", name, resp.StatusCode, body, c.want)
		}
	}
	if v := ce.version(t); v != 1 {
		t.Errorf("a refused bulk edit was saved: version %d", v)
	}
}

// A value the store refuses (a NUL byte, a carriage return) is refused by its line in the bulk edit and the
// import, not with the store's or envimport.Parse's text, which name the key.
func TestEnvPastedBadValueNamesLines(t *testing.T) {
	ce := newEnvCheckEnv(t, envstore.Entry{Key: "A", Value: secret.New("1")})
	const text = "A=2\nVALUE_WITH_NUL=x\x00y\nVALUE_WITH_CR=x\ry\n"
	resp, body := ce.bulk(t, text)
	if want := "invalid env: the values on lines 2, 3 must not contain NUL or newlines\n"; resp.StatusCode != http.StatusUnprocessableEntity || body != want {
		t.Errorf("bulk: %d %q, want 422 %q", resp.StatusCode, body, want)
	}
	resp, body = ce.importFile(t, text, nil)
	if want := "import rejected: the values on lines 2, 3 must not contain NUL or newlines\n"; resp.StatusCode != http.StatusUnprocessableEntity || body != want {
		t.Errorf("import: %d %q, want 422 %q", resp.StatusCode, body, want)
	}
	resp, body = ce.importFile(t, "A=2\nVALUE_WITH_CR=x\ry\n", nil)
	if want := "import rejected: the value on line 2 must not contain NUL or newlines\n"; resp.StatusCode != http.StatusUnprocessableEntity || body != want {
		t.Errorf("import, CR: %d %q, want 422 %q", resp.StatusCode, body, want)
	}
	if v := ce.version(t); v != 1 {
		t.Errorf("a refused change was saved: version %d", v)
	}
}

// The import's backstop refusal of a plain value that looks like a secret (envimport.ValidateForIngest; Parse
// already classifies such a value as a secret) names lines, never keys.
func TestEnvImportPlainSecretNamesLines(t *testing.T) {
	entries := []envimport.Entry{
		{Key: "A", Value: secret.New("1")},
		{Key: "DATABASE_URL", Value: secret.New(envFakeURL)},
		{Key: "QUEUE_URL", Value: secret.New(envFakeURLTwo), Secret: true},
		{Key: "CALLBACK_URL", Value: secret.New(envFakeURLTwo)},
	}
	lines := map[string]int{"A": 1, "DATABASE_URL": 4, "QUEUE_URL": 2, "CALLBACK_URL": 3}
	got := envPlainSecretLines(entries, lines)
	if fmt.Sprint(got) != "[3 4]" {
		t.Errorf("envPlainSecretLines = %v, want [3 4]", got)
	}
	if text, want := envPlainSecretText(got), "the values on lines 3, 4 look like secrets and cannot be stored as plain values — they must be secrets (this cannot be overridden)"; text != want {
		t.Errorf("text %q, want %q", text, want)
	}
	if text, want := envPlainSecretText([]int{4}), "the value on line 4 looks like a secret and cannot be stored as a plain value — it must be a secret (this cannot be overridden)"; text != want {
		t.Errorf("text %q, want %q", text, want)
	}
}

// Abuse: whatever is pasted into the bulk edit or uploaded to the import (variable names, lower-case names,
// credential-looking and hex "keys", URL lines, values with secrets, NUL bytes or carriage returns in them), a
// refusal never shows any part of a key. Every generated key carries the marker "qzx" in some case; the hex keys
// are checked on their own.
func TestEnvPastedRefusalsNeverShowKeys(t *testing.T) {
	ce := newEnvCheckEnv(t, envstore.Entry{Key: "A", Value: secret.New("1")})
	rng := rand.New(rand.NewSource(7))
	hexKeys := []string{"0123456789abcdef0123456789abcdef", "FEDCBA9876543210FEDCBA9876543210"}
	keys := []func(i int) string{
		func(i int) string { return fmt.Sprintf("QZX_%d", i) },
		func(i int) string { return fmt.Sprintf("qzx_lower_%d", i) },
		func(i int) string { return fmt.Sprintf("QzxAbCdEfGh%dIjKlMnOpQrStUv", i) },
		func(i int) string { return fmt.Sprintf("https://u:pw@qzx%d.example.com/x?t", i) },
		func(i int) string { return hexKeys[i%len(hexKeys)] },
		func(i int) string { return fmt.Sprintf("QzxShort%d", i) },
	}
	values := []string{"1", "plain words", envFakeURL, envFakeURLTwo, "x\x00y", "x\ry", ""}
	refusals := 0
	for i := 0; i < 150; i++ {
		var b strings.Builder
		for j, n := 0, 1+rng.Intn(5); j < n; j++ {
			fmt.Fprintf(&b, "%s=%s\n", keys[rng.Intn(len(keys))](rng.Intn(50)), values[rng.Intn(len(values))])
		}
		text := b.String()
		for _, send := range []func() (*http.Response, string){
			func() (*http.Response, string) { return ce.bulk(t, text) },
			func() (*http.Response, string) { return ce.importFile(t, text, nil) },
		} {
			resp, body := send()
			// Intentional: the import's 409 lists the existing secrets it would change, by name, to be confirmed.
			if resp.StatusCode < 400 || resp.StatusCode == http.StatusConflict {
				continue
			}
			refusals++
			lower := strings.ToLower(body)
			if strings.Contains(lower, "qzx") || strings.Contains(lower, "0123456789abcdef") || strings.Contains(lower, "fedcba9876543210") {
				t.Fatalf("text %q: the refusal %d shows a key: %q", text, resp.StatusCode, body)
			}
		}
	}
	if refusals < 100 {
		t.Errorf("only %d refusals: the generator doesn't exercise the refusals", refusals)
	}
}
