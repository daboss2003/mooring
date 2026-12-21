package gitstore

import (
	"context"
	"strings"
	"testing"
)

// Every token RotateWebhook issues has the form WebhookTokenShaped accepts, and nothing of
// another length or alphabet does.
func TestWebhookTokenShaped(t *testing.T) {
	s := newTestStore(t)
	if err := s.Save(context.Background(), SaveInput{
		Project: "shop", RepoURL: "https://github.com/o/shop.git", Ref: "refs/heads/main",
		ComposePath: "docker-compose.yml", BuildPolicy: "never",
	}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 64; i++ {
		token, _, err := s.RotateWebhook(context.Background(), "shop")
		if err != nil {
			t.Fatal(err)
		}
		if !WebhookTokenShaped(token) {
			t.Fatalf("an issued token is refused (length %d)", len(token))
		}
	}
	ok := strings.Repeat("a", 43)
	if !WebhookTokenShaped(ok) || !WebhookTokenShaped(strings.Repeat("-", 42)+"_") {
		t.Error("a 43-character base64url value is refused")
	}
	for _, bad := range []string{
		"", "x", ok[:42], ok + "a", strings.Repeat("a", 8000),
		ok[:42] + "=", ok[:42] + "+", ok[:42] + "/", ok[:42] + ".", ok[:42] + " ", ok[:42] + "\n",
		ok[:42] + "%", ok[:41] + "é", "pr/" + ok[:40],
	} {
		if WebhookTokenShaped(bad) {
			t.Errorf("accepted %q (length %d)", bad[:min(len(bad), 50)], len(bad))
		}
	}
}
