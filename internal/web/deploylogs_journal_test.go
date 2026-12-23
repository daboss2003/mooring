package web

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/secret"
)

// newTextLog is a Mooring log that writes text records to w.
func newTextLog(w io.Writer) *slog.Logger { return slog.New(slog.NewTextHandler(w, nil)) }

const journalToken = "tok-example-0123456789"

// journalDeploy is a mountDeploy whose app "shop" has a stored secret its start prints, and whose Mooring log
// is captured.
func journalDeploy(t *testing.T) (*mountDeploy, *syncBuffer) {
	t.Helper()
	m := newMountDeploy(t)
	if _, err := m.e.srv.envStore.Save(context.Background(), "shop", []envstore.Entry{{Key: "API_TOKEN", Value: secret.New(journalToken), Secret: true}}, "operator"); err != nil {
		t.Fatal(err)
	}
	m.echoOnUp(t, "app: token "+journalToken)
	m.sha = gitObjStoreFixture(t, m.e.srv.gitObjectDir("shop"), mountReleaseYAML("          - {source: data, target: /data}\n"))
	m.cfg = configureRepo(t, m.e, "shop", m.sha)
	logs := &syncBuffer{}
	m.e.srv.log = newTextLog(logs)
	return m, logs
}

// checkJournal fails unless the captured log has the printed line, masked, under msg.
func checkJournal(t *testing.T, logs *syncBuffer, msg string) {
	t.Helper()
	out := logs.String()
	if strings.Contains(out, journalToken) {
		t.Fatalf("Mooring's log holds the secret:\n%s", out)
	}
	found := false
	for _, rec := range strings.Split(out, "\n") {
		if strings.Contains(rec, "msg=\""+msg+"\"") && strings.Contains(rec, `line="app: token [redacted]"`) {
			found = true
		}
	}
	if !found {
		t.Fatalf("no %q record with the masked line:\n%s", msg, out)
	}
}

// An auto-deploy (webhook or poller) writes its lines to Mooring's log masked.
func TestAutoDeployJournalIsMasked(t *testing.T) {
	m, logs := journalDeploy(t)
	m.e.srv.autoDeploy(context.Background(), m.cfg, m.sha, "webhook")
	if !strings.Contains(logs.String(), "deployed "+m.sha[:12]) {
		t.Fatalf("the auto-deploy must run:\n%s", logs.String())
	}
	checkJournal(t, logs, "git auto-deploy")
}

// So does an API deploy.
func TestAPIDeployJournalIsMasked(t *testing.T) {
	m, logs := journalDeploy(t)
	m.e.srv.runAPIDeploy(context.Background(), m.cfg, m.sha, "api:tok-1", "198.51.100.7")
	if !strings.Contains(logs.String(), "deployed "+m.sha[:12]) {
		t.Fatalf("the API deploy must run:\n%s", logs.String())
	}
	checkJournal(t, logs, "git api deploy")
}

// A preview's journal masks the preview's own secrets and the base app's values (the preview copies the
// base's literals during the deploy, after the masker is built).
func TestPreviewJournalIsMasked(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	ctx := context.Background()
	if _, err := e.srv.envStore.Save(ctx, "shop", []envstore.Entry{{Key: "DATABASE_URL", Value: secret.New("postgres://app:notreallysecret@db.example.test/app")}}, "operator"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.envStore.Save(ctx, "shop-pr7", []envstore.Entry{{Key: "SESSION_KEY", Value: secret.New("preview-session-key-01"), Secret: true}}, "preview:shop"); err != nil {
		t.Fatal(err)
	}
	logs := &syncBuffer{}
	e.srv.log = newTextLog(logs)
	onLine := e.srv.previewJournal("shop", 7)
	onLine("migrate postgres://app:notreallysecret@db.example.test/app with preview-session-key-01")
	out := logs.String()
	if strings.Contains(out, "notreallysecret") || strings.Contains(out, "preview-session-key-01") {
		t.Fatalf("Mooring's log holds a secret:\n%s", out)
	}
	if !strings.Contains(out, `msg=preview base=shop pr=7 line="migrate [redacted] with [redacted]"`) {
		t.Fatalf("record:\n%s", out)
	}
}
