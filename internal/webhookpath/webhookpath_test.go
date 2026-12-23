package webhookpath

import (
	"strings"
	"testing"
)

// hookToken has the form of a webhook URL token (43 characters of unpadded URL-safe base64, as gitstore issues) and
// is no secret.
var hookToken = strings.Repeat("hookTok-", 6)[:43]

// A path whose first non-empty segment is "webhook" in any letter case is "/webhook/…", or "/webhook/pr/…" when its
// next non-empty segment is "pr" in any letter case; any other path is returned as it is. The first rows are
// internal/web's TestAllowlistDenyTargetRule (allowlist denials record Redact's path).
func TestRedact(t *testing.T) {
	cases := []struct {
		path, want string
		ok         bool
	}{
		{"/webhook/tok-example", "/webhook/…", true},
		{"/webhook/pr/tok-example", "/webhook/pr/…", true},
		{"/Webhook/PR/tok-example", "/webhook/pr/…", true},
		{"/WEBHOOK/tok-example/more/x", "/webhook/…", true},
		{"//webhook///pr//tok-example/", "/webhook/pr/…", true},
		{"webhook/tok-example", "/webhook/…", true},
		{"/webhook", "/webhook/…", true},
		{"/webhook/", "/webhook/…", true},
		{"/webhook/pr", "/webhook/pr/…", true},
		{"/webhook/prs/tok-example", "/webhook/…", true},
		{"/webhook/tok-example/pr/x", "/webhook/…", true},
		{"/webhooks/tok-example", "/webhooks/tok-example", false},
		{"/hooks/webhook/tok-example", "/hooks/webhook/tok-example", false},
		{"/apps/shop/git/webhook-rotate", "/apps/shop/git/webhook-rotate", false},
		{"/", "/", false},
		{"", "", false},
		{"/api/v1/apps/shop/deploy", "/api/v1/apps/shop/deploy", false},
		{"/webhook../x", "/webhook../x", false},
		{"/WebHook/pR/" + strings.Repeat("t", 2000), "/webhook/pr/…", true},

		{"/webhook/" + hookToken, "/webhook/…", true},
		{"/webhook/pr/" + hookToken, "/webhook/pr/…", true},
		{"/wEbHoOk//" + hookToken + "/", "/webhook/…", true},
		{"///webhook", "/webhook/…", true},
		{"WEBHOOK", "/webhook/…", true},
		{"/webhook//", "/webhook/…", true},
		{"/webhook/pr/", "/webhook/pr/…", true},
		{"/webhook/PR/pr", "/webhook/pr/…", true},
		{"/webhook/p/" + hookToken, "/webhook/…", true},
		{"/webhook/pr" + hookToken, "/webhook/…", true},
		{"/webhook/…", "/webhook/…", true},
		{"/webhook/pr/…", "/webhook/pr/…", true},
		{"///", "///", false},
		{"/webhoo/" + hookToken, "/webhoo/" + hookToken, false},
		{"/webhookpr/" + hookToken, "/webhookpr/" + hookToken, false},
		{"/pr/webhook/" + hookToken, "/pr/webhook/" + hookToken, false},
		{"/web/hook/" + hookToken, "/web/hook/" + hookToken, false},
		{"/ webhook/" + hookToken, "/ webhook/" + hookToken, false},
	}
	for _, c := range cases {
		got, ok := Redact(c.path)
		if got != c.want || ok != c.ok {
			t.Errorf("Redact(%.60q) = %q, %v; want %q, %v", c.path, got, ok, c.want, c.ok)
		}
		if strings.Contains(c.path, hookToken) && c.ok && strings.Contains(got, hookToken[:8]) {
			t.Errorf("Redact(%.60q) kept the token: %q", c.path, got)
		}
	}
}

// Redact's own output is a webhook path whose redaction is itself, so applying it twice changes nothing.
func TestRedactIsIdempotent(t *testing.T) {
	for _, p := range []string{"/webhook/" + hookToken, "/webhook/pr/" + hookToken, "/Webhook", "/x/webhook/y", ""} {
		once, _ := Redact(p)
		if twice, _ := Redact(once); twice != once {
			t.Errorf("Redact(Redact(%q)) = %q, want %q", p, twice, once)
		}
	}
}
