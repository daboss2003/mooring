package main

import (
	"context"
	"database/sql"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/settingsstore"
)

// docHost is cliHost with its config.yaml rewritten by edit (nil: as cliHost wrote it).
func docHost(t *testing.T, edit func(string) string) (cfgPath, dataDir string) {
	t.Helper()
	cfgPath, dataDir = cliHost(t)
	if edit == nil {
		return cfgPath, dataDir
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte(edit(string(raw))), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgPath, dataDir
}

// docNoACME drops edge.acme_email and edge.acme_ca from cliHost's config.yaml: the file phase takes
// it, the service needs them from the dashboard settings.
func docNoACME(s string) string {
	var b strings.Builder
	for _, line := range strings.SplitAfter(s, "\n") {
		if strings.HasPrefix(line, "  acme_email:") || strings.HasPrefix(line, "  acme_ca:") {
			continue
		}
		b.WriteString(line)
	}
	return b.String()
}

// docAppendTo returns an edit that appends extra to config.yaml (after docNoACME when noACME).
func docAppendTo(noACME bool, extra string) func(string) string {
	return func(s string) string {
		if noACME {
			s = docNoACME(s)
		}
		return s + extra
	}
}

// docACMEDoc is a settings document with the two keys docNoACME drops.
const docACMEDoc = "edge:\n  acme_email: \"ops@example.com\"\n  acme_ca: \"https://acme.example/directory\"\n"

// docAppend stores doc as the newest version of dataDir's settings and returns its id.
func docAppend(t *testing.T, dataDir, doc string) int64 {
	t.Helper()
	ctx := context.Background()
	db := openTestDB(t, dataDir)
	defer db.Close()
	st, err := settingsstore.New(db, make([]byte, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	var expect int64
	if v, err := st.Latest(ctx); err == nil && v != nil {
		expect = v.ID
	}
	v, err := st.Append(ctx, []byte(doc), "root", settingsstore.SourceCLI, "", expect)
	if err != nil {
		t.Fatal(err)
	}
	return v.ID
}

// docTamper changes the newest stored version of dataDir's settings behind its mac.
func docTamper(t *testing.T, dataDir string) {
	t.Helper()
	db := openTestDB(t, dataDir)
	defer db.Close()
	if _, err := db.Exec(`UPDATE settings_versions SET note = 'edited' WHERE id = (SELECT MAX(id) FROM settings_versions)`); err != nil {
		t.Fatal(err)
	}
}

// docEmptyDB makes dataDir's database with every table and no settings version.
func docEmptyDB(t *testing.T, dataDir string) {
	t.Helper()
	openTestDB(t, dataDir).Close()
}

// docNoTable makes dataDir's database one from before the settings table (v0.37.0).
func docNoTable(t *testing.T, dataDir string) {
	t.Helper()
	raw, err := sql.Open("sqlite", "file:"+filepath.Join(dataDir, "mooring.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`CREATE TABLE schema_meta (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at INTEGER NOT NULL DEFAULT 0); INSERT INTO schema_meta(version, name) VALUES (45, 'x')`); err != nil {
		t.Fatal(err)
	}
}

// docLockOut makes dataDir unreadable to this user for the rest of the test (skipped as root, who
// reads it anyway).
func docLockOut(t *testing.T, dataDir string) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root reads a directory of mode 0")
	}
	if err := os.Chmod(dataDir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dataDir, 0o700) })
}

// docLine is the first line named name, and whether there is one.
func docLine(lines []result, name string) (result, bool) {
	for _, x := range lines {
		if x.name == name {
			return x, true
		}
	}
	return result{}, false
}

// docMustLine is docLine for a line that must be there.
func docMustLine(t *testing.T, lines []result, name string) result {
	t.Helper()
	x, ok := docLine(lines, name)
	if !ok {
		t.Fatalf("no %s line in %+v", name, lines)
	}
	return x
}

// docFails reports whether doctor exits non-zero with lines in its report.
func docFails(lines []result) bool { return doctorExit(report{results: lines}) != nil }

// A key config.yaml leaves to the dashboard settings is judged with them: edge.acme_email from a
// stored version passes, and the same file without one is a fail (the service would not start).
func TestDoctorLoadDashboardACME(t *testing.T) {
	ctx := context.Background()

	t.Run("set in the dashboard", func(t *testing.T) {
		cfgPath, dataDir := docHost(t, docNoACME)
		docAppend(t, dataDir, docACMEDoc)
		cfg, src, lines := doctorLoad(ctx, cfgPath)
		if x, ok := docLine(lines, "config"); ok {
			t.Fatalf("a file the dashboard settings complete has a config line: %+v", x)
		}
		if s := docMustLine(t, lines, "settings"); s.state != "ok" || s.detail != "2 keys set in the dashboard settings (version 1)" {
			t.Errorf("settings line %+v", s)
		}
		if cfg == nil || cfg.Edge.ACMEEmail != "ops@example.com" || src["edge.acme_email"].Kind != config.SourceDashboard {
			t.Fatalf("the runtime checks must get the effective config: %+v from %+v", cfg, src["edge.acme_email"])
		}
		if docFails(lines) {
			t.Error("doctor fails a config the service starts with")
		}
	})

	for _, tc := range []struct {
		name, settings, fix string
		db                  func(t *testing.T, dataDir string)
	}{
		{"no database", "no dashboard settings (there is no database yet)",
			"set edge.acme_email and edge.acme_ca in " + config.DefaultPath + " (there is no database yet, so the first start needs them there)", func(*testing.T, string) {}},
		{"no version", "no dashboard settings",
			"set edge.acme_email and edge.acme_ca in " + config.DefaultPath + ", or all of them in one call: sudo mooring settings set edge.acme_email VALUE edge.acme_ca VALUE (or sudo mooring settings import FILE)", docEmptyDB},
	} {
		t.Run("not set: "+tc.name, func(t *testing.T) {
			cfgPath, dataDir := docHost(t, docNoACME)
			tc.db(t, dataDir)
			cfg, _, lines := doctorLoad(ctx, cfgPath)
			c := docMustLine(t, lines, "config")
			if c.state != "fail" || !strings.Contains(c.detail, cfgPath+" is refused; the service will not start with it") ||
				!strings.Contains(c.detail, "edge.acme_email") || !strings.Contains(c.detail, "set it in config.yaml or in the dashboard settings") {
				t.Errorf("config line %+v", c)
			}
			if c.fix != tc.fix+", then check again: "+checkCommand+" (doctor's other checks used config.yaml alone)" {
				t.Errorf("fix %q", c.fix)
			}
			if s := docMustLine(t, lines, "settings"); s.state != "ok" || s.detail != tc.settings {
				t.Errorf("settings line %+v", s)
			}
			if !docFails(lines) {
				t.Error("doctor must exit non-zero: the service will not start")
			}
			if cfg == nil {
				t.Error("the runtime checks get config.yaml alone (it passed the file phase), not the defaults")
			}
		})
	}
}

// A stored version that makes the effective config invalid is a fail naming the key as the
// dashboard's; the runtime checks fall back to config.yaml alone.
func TestDoctorLoadRefusedTogether(t *testing.T) {
	cfgPath, dataDir := docHost(t, nil)
	docAppend(t, dataDir, "session:\n  idle_timeout: 10s\n")
	cfg, _, lines := doctorLoad(context.Background(), cfgPath)
	c := docMustLine(t, lines, "config")
	if c.state != "fail" || !strings.Contains(c.detail, "refused together with the dashboard settings (version 1)") ||
		!strings.Contains(c.detail, "session.idle_timeout is set in the dashboard settings") {
		t.Errorf("config line %+v", c)
	}
	if !strings.Contains(c.fix, config.DefaultPath+" or in the dashboard settings ("+settingsSetHow+")") {
		t.Errorf("fix %q", c.fix)
	}
	if !docFails(lines) {
		t.Error("doctor must exit non-zero")
	}
	if cfg == nil || cfg.Session.IdleTimeout.D() == 10*time.Second {
		t.Errorf("the runtime checks must use config.yaml alone, not the refused value: %+v", cfg)
	}
}

// The base domain from the dashboard settings decides the dashboard hostname doctor reports, and the
// repeated-label warning says where to change it.
func TestDoctorLoadDashboardBaseDomain(t *testing.T) {
	ctx := context.Background()
	cfgPath, dataDir := docHost(t, docAppendTo(false, "admin:\n  subdomain: \"dash\"\n"))
	docAppend(t, dataDir, "edge:\n  base_domain: dash.example.com\n")
	cfg, src, lines := doctorLoad(ctx, cfgPath)
	if x, ok := docLine(lines, "config"); ok {
		t.Fatalf("config line %+v", x)
	}
	host := hostnameResults(cfg, src)
	var ok, warn bool
	for _, x := range host {
		ok = ok || (x.state == "ok" && strings.Contains(x.detail, "dash.dash.example.com"))
		warn = warn || (x.state == "warn" && strings.Contains(x.detail, "which is set in the dashboard settings") && strings.Contains(x.detail, settingsSetHow))
	}
	if !ok || !warn {
		t.Errorf("the hostnames must be the effective config's, the warning must name the dashboard: %+v", host)
	}

	// Without the version the same file is refused (admin.subdomain needs a base domain).
	cfgPath2, _ := docHost(t, docAppendTo(false, "admin:\n  subdomain: \"dash\"\n"))
	_, _, lines = doctorLoad(ctx, cfgPath2)
	if c := docMustLine(t, lines, "config"); c.state != "fail" || !strings.Contains(c.detail, "admin.subdomain") {
		t.Errorf("config line %+v", c)
	}
}

// A runtime check reads the effective config: backups.enabled from the dashboard settings.
func TestDoctorLoadDashboardBackups(t *testing.T) {
	cfgPath, dataDir := docHost(t, nil)
	docAppend(t, dataDir, "backups:\n  enabled: true\n")
	cfg, src, _ := doctorLoad(context.Background(), cfgPath)
	if b := backupsResult(cfg, src); !strings.Contains(b.detail, "backups are kept only on this server") {
		t.Errorf("backups line %+v", b)
	}
}

// Stored settings that fail their integrity check are a fail (owner decision), are not applied, and
// a file that needs them is judged without them.
func TestDoctorSettingsTampered(t *testing.T) {
	ctx := context.Background()

	t.Run("file valid alone", func(t *testing.T) {
		cfgPath, dataDir := docHost(t, nil)
		docAppend(t, dataDir, "backups:\n  enabled: true\n")
		docTamper(t, dataDir)
		cfg, src, lines := doctorLoad(ctx, cfgPath)
		s := docMustLine(t, lines, "settings")
		if s.state != "fail" || s.detail != settingsTamperedText+" (version 1); Mooring runs on config.yaml and the defaults" || s.fix != settingsRecoverFix {
			t.Errorf("settings line %+v", s)
		}
		if x, ok := docLine(lines, "config"); ok {
			t.Errorf("config line %+v", x)
		}
		if !docFails(lines) {
			t.Error("doctor must exit non-zero")
		}
		if cfg.BackupsOn() || src["backups.enabled"].Kind == config.SourceDashboard {
			t.Error("a tampered version's value was applied")
		}
	})

	t.Run("file needs them", func(t *testing.T) {
		cfgPath, dataDir := docHost(t, docNoACME)
		docAppend(t, dataDir, docACMEDoc)
		docTamper(t, dataDir)
		_, _, lines := doctorLoad(ctx, cfgPath)
		if c := docMustLine(t, lines, "config"); c.state != "fail" || !strings.Contains(c.detail, "edge.acme_email") {
			t.Errorf("config line %+v", c)
		}
		if s := docMustLine(t, lines, "settings"); s.state != "fail" {
			t.Errorf("settings line %+v", s)
		}
	})
}

// A database from before v0.37.0 has no settings: skip, no fail.
func TestDoctorSettingsNoTable(t *testing.T) {
	cfgPath, dataDir := docHost(t, nil)
	docNoTable(t, dataDir)
	_, _, lines := doctorLoad(context.Background(), cfgPath)
	if s := docMustLine(t, lines, "settings"); s.state != "skip" || s.detail != "the database has no settings yet (from before v0.37.0)" {
		t.Errorf("settings line %+v", s)
	}
	if docFails(lines) {
		t.Errorf("doctor fails: %+v", lines)
	}
}

// Settings doctor can't read are a warn naming why; a file that may need them is a warn, not a
// fail (they may hold what it leaves to them).
func TestDoctorSettingsUnreadable(t *testing.T) {
	ctx := context.Background()

	t.Run("permission", func(t *testing.T) {
		cfgPath, dataDir := docHost(t, docNoACME)
		docAppend(t, dataDir, docACMEDoc)
		docLockOut(t, dataDir)
		cfg, src, lines := doctorLoad(ctx, cfgPath)
		s := docMustLine(t, lines, "settings")
		if s.state != "warn" || !strings.Contains(s.detail, "could not be read") || !strings.Contains(s.detail, "permission denied") ||
			!strings.Contains(s.detail, "doctor judged config.yaml without them") || s.fix != "run doctor as root: sudo mooring doctor" {
			t.Errorf("settings line %+v", s)
		}
		c := docMustLine(t, lines, "config")
		if c.state != "warn" || !strings.Contains(c.detail, "passes on its own") || !strings.Contains(c.detail, "edge.acme_email") {
			t.Errorf("config line %+v", c)
		}
		if docFails(lines) {
			t.Errorf("doctor fails on settings it could not read: %+v", lines)
		}
		if cfg == nil || src != nil && src["edge.acme_email"].Kind == config.SourceDashboard {
			t.Errorf("cfg %v, src %+v", cfg, src["edge.acme_email"])
		}
	})

	t.Run("not a database", func(t *testing.T) {
		cfgPath, dataDir := docHost(t, nil)
		if err := os.Mkdir(filepath.Join(dataDir, "mooring.db"), 0o700); err != nil {
			t.Fatal(err)
		}
		_, _, lines := doctorLoad(ctx, cfgPath)
		s := docMustLine(t, lines, "settings")
		if s.state != "warn" || s.fix != "run doctor again; if it stays so: sudo mooring settings verify" {
			t.Errorf("settings line %+v", s)
		}
		if _, ok := docLine(lines, "config"); ok || docFails(lines) {
			t.Errorf("lines %+v", lines)
		}
	})
}

// docDirState is every name in dir with its bytes ("" for a directory).
func docDirState(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if e.IsDir() {
			out[e.Name()] = ""
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out[e.Name()] = string(b)
	}
	return out
}

// Neither doctor nor setup writes the database: its bytes stay, and no -wal, -shm or -journal file
// appears beside it.
func TestDoctorNeverWritesDB(t *testing.T) {
	ctx := context.Background()
	for _, tamper := range []bool{false, true} {
		cfgPath, dataDir := docHost(t, docNoACME)
		docAppend(t, dataDir, docACMEDoc)
		if tamper {
			docTamper(t, dataDir)
		}
		before := docDirState(t, dataDir)
		if _, ok := before["mooring.db"]; !ok {
			t.Fatal("fixture: no database")
		}
		doctorLoad(ctx, cfgPath)
		loadSetupConfig(ctx, cfgPath)
		if after := docDirState(t, dataDir); !reflect.DeepEqual(before, after) {
			names := []string{}
			for n := range after {
				names = append(names, n)
			}
			t.Errorf("tampered=%v: the data dir changed (now %v)", tamper, names)
		}
	}
}

func TestSettingsResultTexts(t *testing.T) {
	v := func(id int64, doc string) *settingsstore.Version {
		return &settingsstore.Version{ID: id, Doc: []byte(doc), Valid: true}
	}
	denied := &fs.PathError{Op: "stat", Path: "/var/lib/mooring/mooring.db", Err: fs.ErrPermission}
	for _, tc := range []struct {
		name               string
		st                 settingsState
		src                config.Sources
		docErr             error
		state, detail, fix string
	}{
		{"applied", settingsState{Version: v(3, "backups:\n  enabled: true\n")}, nil, nil,
			"ok", "1 key set in the dashboard settings (version 3)", ""},
		{"overridden", settingsState{Version: v(3, "edge:\n  acme_email: a@example.com\nbackups:\n  enabled: true\n")},
			config.Sources{"edge.acme_email": {Kind: config.SourceFile, Overridden: true}}, nil,
			"ok", "2 keys set in the dashboard settings (version 3); config.yaml overrides 1 key of them: edge.acme_email", ""},
		{"empty version", settingsState{Version: v(4, "")}, nil, nil, "ok", "no key is set in the dashboard settings (version 4)", ""},
		{"none", settingsState{}, nil, nil, "ok", "no dashboard settings", ""},
		{"no database", settingsState{NoDB: true}, nil, nil, "ok", "no dashboard settings (there is no database yet)", ""},
		{"no table", settingsState{NoTable: true}, nil, nil, "skip", "the database has no settings yet (from before v0.37.0)", ""},
		{"tampered", settingsState{Version: &settingsstore.Version{ID: 2}, Tampered: true}, nil, nil,
			"fail", settingsTamperedText + " (version 2); Mooring runs on config.yaml and the defaults", settingsRecoverFix},
		{"refused", settingsState{Version: v(5, "nope: 1\n")}, nil, config.ErrDocument,
			"fail", "the newest stored settings (version 5) are refused: " + config.ErrDocument.Error() + "; the service will not start with them", settingsRecoverFix},
		{"denied", settingsState{ReadErr: denied}, nil, nil,
			"warn", "the dashboard settings could not be read (" + denied.Error() + "): doctor judged config.yaml without them", "run doctor as root: sudo mooring doctor"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := settingsResult(tc.st, tc.src, tc.docErr)
			want := result{"settings", tc.state, tc.detail, tc.fix}
			if got != want {
				t.Errorf("got  %+v\nwant %+v", got, want)
			}
		})
	}
}

// setup plans with config.yaml alone before the first start (no database: a key left to the
// dashboard settings is no error there), and with the effective config once there is one.
func TestLoadSetupConfig(t *testing.T) {
	ctx := context.Background()
	token := "tok-" + "123"
	dns01File := func(s string) string {
		return strings.Replace(s, "  mode: \"managed\"\n", "  mode: \"managed\"\n  base_domain: example.com\n  dns01_credentials:\n    - name: cf\n      provider: cloudflare\n      api_token: "+token+"\n", 1)
	}

	t.Run("no database", func(t *testing.T) {
		cfgPath, _ := docHost(t, docNoACME)
		cfg, _, lines := loadSetupConfig(ctx, cfgPath)
		if cfg == nil || len(lines) != 0 {
			t.Errorf("cfg %v, lines %+v", cfg, lines)
		}
	})

	t.Run("dashboard settings", func(t *testing.T) {
		cfgPath, dataDir := docHost(t, docNoACME)
		docAppend(t, dataDir, docACMEDoc)
		cfg, src, lines := loadSetupConfig(ctx, cfgPath)
		if cfg == nil || cfg.Edge.ACMEEmail != "ops@example.com" || src["edge.acme_email"].Kind != config.SourceDashboard || len(lines) != 0 {
			t.Errorf("cfg %v, lines %+v", cfg, lines)
		}
	})

	t.Run("dns01 from the dashboard plans the plugin", func(t *testing.T) {
		cfgPath, dataDir := docHost(t, dns01File)
		if cfg, _, _ := loadSetupConfig(ctx, cfgPath); cfg == nil || len(dnsProviders(cfg)) != 0 {
			t.Fatalf("fixture: config.yaml alone needs no plugin: %v", cfg)
		}
		docAppend(t, dataDir, "edge:\n  dns01:\n    credential: cf\n")
		cfg, _, lines := loadSetupConfig(ctx, cfgPath)
		if cfg == nil || !reflect.DeepEqual(dnsProviders(cfg), []string{"cloudflare"}) || len(lines) != 0 {
			t.Errorf("providers %v, lines %+v", dnsProviders(cfg), lines)
		}
	})

	t.Run("tampered", func(t *testing.T) {
		cfgPath, dataDir := docHost(t, nil)
		docAppend(t, dataDir, "backups:\n  enabled: true\n")
		docTamper(t, dataDir)
		cfg, _, lines := loadSetupConfig(ctx, cfgPath)
		s := docMustLine(t, lines, "settings")
		if cfg == nil || cfg.BackupsOn() || s.state != "warn" || !strings.Contains(s.detail, settingsTamperedText+" (version 1)") {
			t.Errorf("cfg %v, lines %+v", cfg, lines)
		}
	})

	t.Run("refused together", func(t *testing.T) {
		cfgPath, dataDir := docHost(t, nil)
		docAppend(t, dataDir, "session:\n  idle_timeout: 10s\n")
		cfg, _, lines := loadSetupConfig(ctx, cfgPath)
		c := docMustLine(t, lines, "config")
		if cfg != nil || c.state != "warn" || !strings.Contains(c.detail, "with the dashboard settings:\nsession.idle_timeout: ") {
			t.Errorf("cfg %v, lines %+v", cfg, lines)
		}
	})

	t.Run("unreadable", func(t *testing.T) {
		cfgPath, dataDir := docHost(t, nil)
		docAppend(t, dataDir, "backups:\n  enabled: true\n")
		docLockOut(t, dataDir)
		cfg, _, lines := loadSetupConfig(ctx, cfgPath)
		s := docMustLine(t, lines, "settings")
		if cfg == nil || cfg.BackupsOn() || s.state != "warn" || !strings.Contains(s.detail, "permission denied") {
			t.Errorf("cfg %v, lines %+v", cfg, lines)
		}
	})
}
