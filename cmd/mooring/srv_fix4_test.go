package main

import (
	"context"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/settingsstore"
)

// A reload refused because of a dashboard value config.yaml overrides names the fix: the log line
// carries the unset hint. A reload refused for anything else gets none.
func TestSrvReloadRejectedNamesSettingsUnset(t *testing.T) {
	run := func(t *testing.T, doc string) string {
		t.Helper()
		cfgPath, dataDir := cliSettingsHost(t)
		cliSettingsAppend(t, dataDir, effTestKey(t), doc)
		cliEditConfig(t, cfgPath, cliFix2Header(true))
		db := openTestDB(t, dataDir)
		defer db.Close()
		st, err := settingsstore.New(db, effTestKey(t), nil)
		if err != nil {
			t.Fatal(err)
		}
		log, buf := textLog()
		reloadConfig(context.Background(), configReload{path: cfgPath, live: &serveLive{log: log}, log: log,
			load: func(c context.Context, path string) (*config.Config, settingsState, error) {
				cfg, _, s, _, err := loadEffectiveWith(c, path, st)
				return cfg, s, err
			},
			rejected: func(context.Context) {}, tampered: func(*settingsstore.Version) {},
			reload: func(context.Context, *config.Config) error { return nil }, apply: func(*config.Config) {}})
		return buf.String()
	}
	const hint = `remove a dashboard value marked \"config.yaml overrides it\" with sudo mooring settings unset <key>`
	out := run(t, "edge:\n  trusted_proxies: []\n")
	if !strings.Contains(out, "config reload rejected; keeping previous") || !strings.Contains(out, "hint=\""+hint+"\"") {
		t.Fatalf("overridden value: reload log has no unset hint:\n%s", out)
	}
	out = run(t, "monitor:\n  metrics_retention: 1m\n")
	if !strings.Contains(out, "config reload rejected; keeping previous") || strings.Contains(out, "settings unset") {
		t.Fatalf("value in force: wrong reload log:\n%s", out)
	}
}
