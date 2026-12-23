package web

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/deploylog"
)

// Deleting an app (a preview's teardown is the same) removes its deploy logs; another app's stay.
func TestTeardownRemovesTheAppsDeployLogs(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	st := withDeployLogs(e)
	for _, app := range []string{"shop", "blog"} {
		l, err := st.Begin(deploylog.Meta{App: app, Source: "manual", Actor: "operator"}, nil, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if err := l.Finish(deploylog.OutcomeOK, "", time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if err, errs := e.srv.teardownApp(context.Background(), "shop"); err != nil || len(errs) != 0 {
		t.Fatalf("teardown: %v %v", err, errs)
	}
	if _, err := os.Lstat(filepath.Join(e.srv.cfg.DataDir, "deploy-logs", "shop")); !os.IsNotExist(err) {
		t.Fatalf("<data_dir>/deploy-logs/shop must be gone: %v", err)
	}
	if logs, err := st.List("blog"); err != nil || len(logs) != 1 {
		t.Fatalf("blog's logs stay: %v %+v", err, logs)
	}
}

// A failure to remove them is reported like the other per-app removals.
func TestTeardownReportsADeployLogRemovalFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root removes what a read-only folder holds")
	}
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	// The app's folder holds a folder it can't empty: a read-only one with a file in it.
	root := filepath.Join(t.TempDir(), "deploy-logs")
	e.srv.deployLogs = deploylog.NewStore(root)
	sub := filepath.Join(root, "shop", "sub")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "1.log"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sub, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(sub, 0o700) })
	err, errs := e.srv.teardownApp(context.Background(), "shop")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range errs {
		msg := e.Error()
		if strings.HasPrefix(msg, "deploy logs: ") && !strings.HasPrefix(msg, "deploy logs: deploy logs") {
			found = true
		}
	}
	if !found {
		t.Fatalf("errs %v: want one deploy logs entry", errs)
	}
}
