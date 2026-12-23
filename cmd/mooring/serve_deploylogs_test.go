package main

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
)

// serve keeps deploy logs under <data_dir>/deploy-logs and masks their lines with the security-log
// redactor's credential patterns, whether or not security logs are on.
func TestServeDeployLogs(t *testing.T) {
	for _, on := range []bool{false, true} {
		path, dataDir := cliHost(t)
		cfg, err := config.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		cfg.SecurityLogs.Enabled = &on
		st, text := serveDeployLogs(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if st == nil || st.Root() != filepath.Join(dataDir, "deploy-logs") {
			t.Fatalf("security logs %v: store %+v, want it rooted at <data_dir>/deploy-logs", on, st)
		}
		if text == nil {
			t.Fatalf("security logs %v: no credential masking", on)
		}
		pemBegin := "-----BEGIN " + "PRIVATE KEY-----"
		if got := text("key " + pemBegin + " notakeynotakey"); strings.Contains(got, "notakeynotakey") || !strings.Contains(got, "[redacted]") {
			t.Fatalf("security logs %v: a PEM line is masked: %q", on, got)
		}
		if got := text("building web"); got != "building web" {
			t.Fatalf("plain text is unchanged: %q", got)
		}
	}
}

// A key that can't be decoded leaves the masking to the app's stored secrets; the store is still there.
func TestServeDeployLogsWithoutAKey(t *testing.T) {
	cfg := &config.Config{DataDir: t.TempDir(), EncryptionKey: "not base64"}
	st, text := serveDeployLogs(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if st == nil || text != nil {
		t.Fatalf("store %v, text set %v", st, text != nil)
	}
}

// The dashboard gets both.
func TestServeWiresDeployLogs(t *testing.T) {
	b, err := os.ReadFile("cmd_serve.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	built, deps := strings.Index(s, "deployLogStore, deployLogText := serveDeployLogs(cfg, log)"), strings.Index(s, "srv, err := web.New(cfg, web.Deps{")
	if built < 0 || deps < built {
		t.Fatalf("serveDeployLogs must run before web.New (%d, %d)", built, deps)
	}
	rest := s[deps:]
	end := strings.Index(rest, "\n\t})")
	if end < 0 {
		t.Fatal("no end of web.Deps")
	}
	for _, want := range []string{"DeployLogs:", "deployLogStore,", "DeployLogText:", "deployLogText,"} {
		if !strings.Contains(rest[:end], want) {
			t.Errorf("web.Deps lacks %q", want)
		}
	}
}
