package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/web"
)

// appRulesHost is a config whose data_dir holds compose/<slug>/problems.json for each record given
// (written as the service writes it, 0600 in 0700 directories).
func appRulesHost(t *testing.T, records map[string]string) *config.Config {
	t.Helper()
	dataDir := t.TempDir()
	for slug, body := range records {
		dir := filepath.Join(dataDir, "compose", slug)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "problems.json"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return &config.Config{DataDir: dataDir}
}

const (
	blockedRecord = `{"version":1,"kind":"blocked","source":"git","file":"mooring.yaml","commit":"` + "0123456789abcdef0123456789abcdef01234567" + `","checked_at":"2026-11-26T10:00:00Z",
  "problems":[{"rule":"service \"web\" bind source \"data/uploads\" is inside bind source \"data\" of service \"web\"","line":18,"path":"spec.compose.services.web.volumes[1].source"},
              {"rule":"another one"}]}`
	nextDeployRecord = `{"version":1,"kind":"next_deploy","source":"git","file":"mooring.staging.yaml","checked_at":"2026-11-26T10:00:00Z",
  "problems":[{"rule":"edge l4_route listen port 9001 is not allowed","line":16,"path":"spec.edge.l4_routes[0].listen"}]}`
	legacyRecord    = `{"version":1,"kind":"blocked","source":"provisioned","checked_at":"2026-11-26T10:00:00Z","problems":[{"rule":"service \"web\": bind source \"./.\" is the app directory itself"}]}`
	noComposeRecord = `{"version":1,"kind":"no_compose_file","source":"git","file":"mooring.yaml","checked_at":"2026-11-26T10:00:00Z","reason":"its compose file is missing"}`
	setupRecord     = `{"version":1,"kind":"next_deploy","source":"git","file":"mooring.yaml","checked_at":"2026-11-26T10:00:00Z",
  "problems":[{"rule":"spec.setup: produces \"file:.dockerignore\": .dockerignore at the top of the app directory is written by Mooring at each deploy","line":20,"path":"spec.setup.produces[0]"}]}`
)

func TestDoctorAppRules(t *testing.T) {
	t.Run("no record", func(t *testing.T) {
		withApp := appRulesHost(t, nil)
		if err := os.MkdirAll(filepath.Join(withApp.DataDir, "compose", "shop"), 0o700); err != nil {
			t.Fatal(err)
		}
		for _, cfg := range []*config.Config{appRulesHost(t, nil), {DataDir: filepath.Join(t.TempDir(), "missing")}, withApp} {
			res := checkAppRules(cfg)
			if len(res) != 1 || res[0].state != "ok" || !strings.Contains(res[0].detail, "checked when the service last started") {
				t.Fatalf("results = %+v", res)
			}
		}
	})
	t.Run("blocked", func(t *testing.T) {
		res := checkAppRules(appRulesHost(t, map[string]string{"shop": blockedRecord}))
		// Owner decision: a blocked app is a warning, not a failure (doctor exits 0).
		if len(res) != 1 || res[0].state != "warn" || res[0].name != "app rules" {
			t.Fatalf("results = %+v", res)
		}
		for _, want := range []string{"app shop can't be started or restarted: ", `bind source "data/uploads" is inside bind source "data"`,
			"(mooring.yaml line 18 (spec.compose.services.web.volumes[1].source))", "and 1 more"} {
			if !strings.Contains(res[0].detail, want) {
				t.Errorf("detail lacks %q: %s", want, res[0].detail)
			}
		}
		for _, want := range []string{"change mooring.yaml line 18 (spec.compose.services.web.volumes[1].source)", "push", "deploy shop", "only stop works"} {
			if !strings.Contains(res[0].fix, want) {
				t.Errorf("fix lacks %q: %s", want, res[0].fix)
			}
		}
	})
	t.Run("next deploy", func(t *testing.T) {
		res := checkAppRules(appRulesHost(t, map[string]string{"api": nextDeployRecord}))
		if len(res) != 1 || res[0].state != "warn" ||
			!strings.Contains(res[0].detail, "app api's deployed version can't be deployed again: edge l4_route listen port 9001 is not allowed (mooring.staging.yaml line 16 (spec.edge.l4_routes[0].listen))") ||
			!strings.Contains(res[0].fix, "change mooring.staging.yaml line 16") {
			t.Fatalf("results = %+v", res)
		}
	})
	t.Run("legacy app", func(t *testing.T) {
		res := checkAppRules(appRulesHost(t, map[string]string{"old": legacyRecord}))
		if len(res) != 1 || res[0].state != "warn" || !strings.Contains(res[0].fix, "deploy old from a mooring.yaml that passes") {
			t.Fatalf("results = %+v", res)
		}
	})
	t.Run("no compose file", func(t *testing.T) {
		res := checkAppRules(appRulesHost(t, map[string]string{"shop": noComposeRecord}))
		if len(res) != 1 || res[0].state != "warn" || res[0].detail != "app shop can't be started or restarted: its compose file is missing" ||
			!strings.Contains(res[0].fix, "deploy shop again") || !strings.Contains(res[0].fix, "only stop works") || strings.Contains(res[0].fix, "backup-and-recovery") {
			t.Fatalf("results = %+v", res)
		}
		key := strings.Replace(noComposeRecord, "its compose file is missing", web.AppRulesReasonKeyChange, 1)
		res = checkAppRules(appRulesHost(t, map[string]string{"shop": key}))
		if len(res) != 1 || !strings.Contains(res[0].fix, "docs/backup-and-recovery.md") {
			t.Fatalf("after a master-key change the fix names the docs: %+v", res)
		}
	})
	t.Run("an env Mooring can't hand to docker compose", func(t *testing.T) {
		for name, c := range map[string]struct{ reason, fix string }{
			".env": {"its .env is refused: .env in the app directory is a symbolic link. Mooring passes .env to docker compose only as a regular file of at most 1 MiB. Remove the link, or add the app's variables on the Environment page",
				"for shop, fix the app's .env as the reason says, or add the app's variables on its Environment page; the next start or deploy checks it again; until then only stop works (the containers keep running)"},
			"env file": {"its env file can't be written: env A: the value contains a NUL byte, which an env file can't carry",
				"for shop, fix what the reason names, in the app's .env or in its variables on its Environment page; the next start or deploy checks it again; until then only stop works (the containers keep running)"},
			"stored environment too large": {"its stored environment can't be read: the app's environment takes 32.1 MiB in Mooring's store, more than the 32 MiB Mooring reads (it was saved before the 16 MiB limit existed); roll the environment back to an earlier, smaller version on the app's Env page, or delete the app",
				"for shop, roll the app's environment back to an earlier, smaller version on its Environment page; the next start or deploy checks it again; until then only stop works (the containers keep running)"},
			"stored environment unreadable": {"its stored environment can't be read: a database or decryption error (the reason is in Mooring's log)",
				"for shop, roll the app's environment back on its Environment page, or check the database and the master key (encryption_key); the reason is in Mooring's log; the next start or deploy checks it again; until then only stop works (the containers keep running)"},
		} {
			body := strings.Replace(noComposeRecord, "its compose file is missing", c.reason, 1)
			res := checkAppRules(appRulesHost(t, map[string]string{"shop": body}))
			if len(res) != 1 || res[0].state != "warn" || res[0].detail != "app shop can't be started or restarted: "+c.reason || res[0].fix != c.fix {
				t.Errorf("%s: results = %+v\nwant fix %q", name, res, c.fix)
			}
		}
	})
	t.Run("a setup.produces rule", func(t *testing.T) {
		res := checkAppRules(appRulesHost(t, map[string]string{"shop": setupRecord}))
		if len(res) != 1 || res[0].state != "warn" || !strings.Contains(res[0].fix, "setup run") {
			t.Fatalf("results = %+v", res)
		}
	})
	t.Run("every affected app, one line each, by name", func(t *testing.T) {
		res := checkAppRules(appRulesHost(t, map[string]string{"zeta": blockedRecord, "alpha": nextDeployRecord}))
		if len(res) != 2 || !strings.Contains(res[0].detail, "app alpha") || !strings.Contains(res[1].detail, "app zeta") {
			t.Fatalf("results = %+v", res)
		}
	})
	t.Run("a broken record is a warning naming the file", func(t *testing.T) {
		for name, body := range map[string]string{
			"not json":      "{",
			"version 2":     strings.Replace(blockedRecord, `"version":1`, `"version":2`, 1),
			"escape":        strings.Replace(blockedRecord, `another one`, `another \u001b[2J one`, 1),
			"too large":     `{"version":1,` + strings.Repeat(" ", 70<<10) + `}`,
			"unknown field": strings.Replace(blockedRecord, `"version":1`, `"version":1,"x":1`, 1),
			"odd path":      strings.Replace(blockedRecord, `spec.compose.services.web.volumes[1].source`, `spec.x $(reboot)`, 1),
		} {
			cfg := appRulesHost(t, map[string]string{"shop": body})
			res := checkAppRules(cfg)
			path := filepath.Join(cfg.DataDir, "compose", "shop", "problems.json")
			if len(res) != 1 || res[0].state != "warn" || !strings.Contains(res[0].detail, path) || strings.Contains(res[0].detail, "\x1b") {
				t.Errorf("%s: results = %+v", name, res)
			}
		}
	})
	t.Run("a link is not followed", func(t *testing.T) {
		cfg := appRulesHost(t, nil)
		target := filepath.Join(t.TempDir(), "elsewhere.json")
		if err := os.WriteFile(target, []byte(blockedRecord), 0o600); err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(cfg.DataDir, "compose", "shop")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(dir, "problems.json")); err != nil {
			t.Fatal(err)
		}
		res := checkAppRules(cfg)
		if len(res) != 1 || res[0].state != "warn" || strings.Contains(res[0].detail, "can't be started") ||
			!strings.Contains(res[0].fix, "remove the link") || strings.Contains(res[0].fix, "writes it again when it starts") {
			t.Fatalf("a symlinked record must be refused, not read, and the fix must say to remove the link: %+v", res)
		}
	})
	t.Run("a linked app directory is not followed", func(t *testing.T) {
		cfg := appRulesHost(t, nil)
		elsewhere := t.TempDir()
		if err := os.WriteFile(filepath.Join(elsewhere, "problems.json"), []byte(blockedRecord), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(cfg.DataDir, "compose"), 0o700); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(cfg.DataDir, "compose", "shop")
		if err := os.Symlink(elsewhere, link); err != nil {
			t.Fatal(err)
		}
		res := checkAppRules(cfg)
		// The link to remove is the directory, not the record in it.
		if len(res) != 1 || res[0].state != "warn" || strings.Contains(res[0].detail, "can't be started") || !strings.HasPrefix(res[0].detail, link+" is a symbolic link") ||
			!strings.Contains(res[0].fix, "remove the link: sudo rm "+link+" (") || strings.Contains(res[0].detail+res[0].fix, "problems.json") {
			t.Fatalf("results = %+v", res)
		}
	})
	t.Run("a record that is not a file", func(t *testing.T) {
		cfg := appRulesHost(t, nil)
		if err := os.MkdirAll(filepath.Join(cfg.DataDir, "compose", "shop", "problems.json"), 0o700); err != nil {
			t.Fatal(err)
		}
		res := checkAppRules(cfg)
		if len(res) != 1 || res[0].state != "warn" || strings.Contains(res[0].detail, "app directory") || !strings.Contains(res[0].detail, "not a regular file") ||
			!strings.Contains(res[0].fix, "remove it") {
			t.Fatalf("results = %+v", res)
		}
	})
	t.Run("an app without a record is skipped", func(t *testing.T) {
		cfg := appRulesHost(t, map[string]string{"shop": blockedRecord})
		if err := os.MkdirAll(filepath.Join(cfg.DataDir, "compose", "fine"), 0o700); err != nil {
			t.Fatal(err)
		}
		if res := checkAppRules(cfg); len(res) != 1 || !strings.Contains(res[0].detail, "app shop") {
			t.Fatalf("results = %+v", res)
		}
	})
}
