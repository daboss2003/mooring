package redact

import (
	"strings"
	"testing"
)

func TestTextMasksCredentialsWithoutPII(t *testing.T) {
	r := newR(t, Options{})
	// Built by concatenation so no line of this file reads as a key to a scanner.
	pemBegin := "-----BEGIN " + "PRIVATE KEY-----"
	for _, c := range []struct {
		name, in, gone, want string
	}{
		{"pem line", "key " + pemBegin + " notakeynotakey", "notakeynotakey", "key [redacted]"},
		{"bearer header", "Authorization: Bearer notarealtoken0123456789", "notarealtoken0123456789", ""},
		{"password pair", "connect password=hunter2hunter2 user=deployer", "hunter2hunter2", "connect password=[redacted] user=deployer"},
		{"url password", "fetch https://deployer:notreallysecret@git.example.test/r.git", "notreallysecret", "fetch https://deployer:[redacted]@git.example.test/r.git"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := r.Text(c.in)
			if strings.Contains(got, c.gone) {
				t.Fatalf("Text(%q) = %q: %q is still there", c.in, got, c.gone)
			}
			if !strings.Contains(got, redacted) {
				t.Fatalf("Text(%q) = %q: want %s in it", c.in, got, redacted)
			}
			if c.want != "" && got != c.want {
				t.Fatalf("Text(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}

	// No personal-data pass: an address stays as written (SearchText, with the pass, hashes it).
	const mail = "build notified ops@example.com"
	if got := r.Text(mail); got != mail {
		t.Errorf("Text(%q) = %q, want it unchanged", mail, got)
	}
	if r.SearchText(mail) == mail {
		t.Errorf("SearchText(%q) must hash the address (the test relies on the pass being the difference)", mail)
	}
}
