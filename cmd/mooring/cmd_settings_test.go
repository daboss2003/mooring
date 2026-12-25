package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/settingsstore"
)

// cliSettingsHost is cliHost with its database created (the settings writers refuse to create one).
func cliSettingsHost(t *testing.T) (cfgPath, dataDir string) {
	t.Helper()
	cfgPath, dataDir = cliHost(t)
	openTestDB(t, dataDir).Close()
	return cfgPath, dataDir
}

// cliSettingsRun runs `mooring settings args…` and returns what it printed and its exit status.
func cliSettingsRun(t *testing.T, args ...string) (out, errOut string, code int) {
	t.Helper()
	var o, e bytes.Buffer
	err := runSettings(args, &o, &e)
	code = exitStatus("settings", err, &e)
	return o.String(), e.String(), code
}

// cliSettingsVersions is every stored version of dataDir's settings, newest first, checked under key.
func cliSettingsVersions(t *testing.T, dataDir string, key []byte) []settingsstore.Version {
	t.Helper()
	db := openTestDB(t, dataDir)
	defer db.Close()
	st, err := settingsstore.New(db, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	vs, err := st.History(context.Background(), settingsstore.KeepVersions)
	if err != nil {
		t.Fatal(err)
	}
	return vs
}

// cliSettingsAppend stores doc as a new version signed under key (bypassing the CLI's checks).
func cliSettingsAppend(t *testing.T, dataDir string, key []byte, doc string) *settingsstore.Version {
	t.Helper()
	db := openTestDB(t, dataDir)
	defer db.Close()
	st, err := settingsstore.New(db, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	latest, err := st.Latest(context.Background())
	var expect int64
	if latest != nil {
		expect = latest.ID
	}
	_ = err
	v, err := st.Append(context.Background(), []byte(doc), "root", settingsstore.SourceCLI, "", expect)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// cliSettingsTamper changes version id's note behind the store's back: its mac no longer verifies.
func cliSettingsTamper(t *testing.T, dataDir string, id int64) {
	t.Helper()
	db := openTestDB(t, dataDir)
	defer db.Close()
	if _, err := db.Exec(`UPDATE settings_versions SET note = 'edited' WHERE id = ?`, id); err != nil {
		t.Fatal(err)
	}
}

// cliSettingsLine is the line of out that mentions key ("" when none does).
func cliSettingsLine(out, key string) string {
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) > 0 && f[0] == key {
			return l
		}
	}
	return ""
}

// cliSettingsAlerts is the settings_changed alerts queued in dataDir's database: level and summary.
func cliSettingsAlerts(t *testing.T, dataDir string) [][2]string {
	t.Helper()
	db := openTestDB(t, dataDir)
	defer db.Close()
	rows, err := db.Query(`SELECT level, summary FROM alert_outbox WHERE kind = ? ORDER BY id`, settingsstore.AlertChanged)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out [][2]string
	for rows.Next() {
		var a [2]string
		if err := rows.Scan(&a[0], &a[1]); err != nil {
			t.Fatal(err)
		}
		out = append(out, a)
	}
	return out
}

func TestSettingsSetGetUnset(t *testing.T) {
	cfgPath, dataDir := cliSettingsHost(t)

	out, errOut, code := cliSettingsRun(t, "set", "monitor.poll_interval", "45s", "--config", cfgPath)
	if code != 0 {
		t.Fatalf("set: exit %d\n%s%s", code, out, errOut)
	}
	for _, want := range []string{"version 1", "monitor.poll_interval", restartCommand} {
		if !strings.Contains(out, want) {
			t.Errorf("set output lacks %q:\n%s", want, out)
		}
	}
	vs := cliSettingsVersions(t, dataDir, effTestKey(t))
	if len(vs) != 1 || vs[0].Source != settingsstore.SourceCLI || vs[0].Actor != "root" || !vs[0].Valid {
		t.Fatalf("versions: %+v", vs)
	}
	if got, ok, _ := config.DocumentGet(vs[0].Doc, "monitor.poll_interval"); !ok || got != "45s" {
		t.Errorf("stored value %q %v", got, ok)
	}
	rows := cliRows(t, dataDir, settingsstore.AuditSave)
	if len(rows) != 1 || rows[0].Outcome != "ok" || !strings.Contains(rows[0].Detail, "monitor.poll_interval") || strings.Contains(rows[0].Detail, "45s") {
		t.Errorf("audit rows: %+v", rows)
	}
	if a := cliSettingsAlerts(t, dataDir); len(a) != 0 {
		t.Errorf("an owner-tier change raised an alert: %v", a)
	}

	out, _, code = cliSettingsRun(t, "get", "monitor.poll_interval", "--config", cfgPath)
	if code != 0 || !strings.Contains(out, "monitor.poll_interval: 45s") || !strings.Contains(out, "dashboard settings") {
		t.Errorf("get: exit %d\n%s", code, out)
	}
	out, _, code = cliSettingsRun(t, "list", "--config", cfgPath)
	if l := cliSettingsLine(out, "monitor.poll_interval"); code != 0 || !strings.Contains(l, "45s") || !strings.Contains(l, "dashboard") {
		t.Errorf("list: exit %d, row %q\n%s", code, l, out)
	}
	if l := cliSettingsLine(out, "edge.acme_email"); !strings.Contains(l, "config.yaml line") {
		t.Errorf("list: acme_email row %q", l)
	}

	out, _, code = cliSettingsRun(t, "unset", "monitor.poll_interval", "--config", cfgPath)
	if code != 0 || !strings.Contains(out, "version 2") {
		t.Fatalf("unset: exit %d\n%s", code, out)
	}
	vs = cliSettingsVersions(t, dataDir, effTestKey(t))
	if len(vs) != 2 || len(vs[0].Doc) != 0 {
		t.Fatalf("after unset: %+v", vs)
	}
	out, _, code = cliSettingsRun(t, "unset", "monitor.poll_interval", "--config", cfgPath)
	if code != 0 || !strings.Contains(out, "nothing changed") || len(cliSettingsVersions(t, dataDir, effTestKey(t))) != 2 {
		t.Errorf("second unset: exit %d\n%s", code, out)
	}
}

func TestSettingsSetLiveAndSecurityKeys(t *testing.T) {
	cfgPath, dataDir := cliSettingsHost(t)
	out, _, code := cliSettingsRun(t, "set", "--config", cfgPath, "server.build_concurrency", "serial")
	if code != 0 || !strings.Contains(out, reloadCommand) || strings.Contains(out, restartCommand) {
		t.Errorf("live key: exit %d\n%s", code, out)
	}
	if a := cliSettingsAlerts(t, dataDir); len(a) != 0 {
		t.Errorf("an owner-tier change raised an alert: %v", a)
	}
	out, _, code = cliSettingsRun(t, "set", "session.idle_timeout", "15m", "--config="+cfgPath)
	if code != 0 {
		t.Fatalf("security key: exit %d\n%s", code, out)
	}
	a := cliSettingsAlerts(t, dataDir)
	if len(a) != 1 || a[0][0] != "warning" || !strings.Contains(a[0][1], "session.idle_timeout") || strings.Contains(a[0][1], "15m") {
		t.Errorf("alerts: %v", a)
	}
	// the same value again: nothing stored, no second alert
	out, _, code = cliSettingsRun(t, "set", "session.idle_timeout", "15m", "--config", cfgPath)
	if code != 0 || !strings.Contains(out, "nothing changed") || len(cliSettingsAlerts(t, dataDir)) != 1 {
		t.Errorf("same value: exit %d\n%s", code, out)
	}
}

func TestSettingsSetRefusesFileAndFileOnlyKeys(t *testing.T) {
	cfgPath, dataDir := cliSettingsHost(t)
	line := 0
	for i, l := range strings.Split(mustReadFile(t, cfgPath), "\n") {
		if strings.Contains(l, "acme_email:") {
			line = i + 1
		}
	}
	cases := []struct {
		args []string
		code int
		want string
	}{
		{[]string{"set", "edge.acme_email", "a@example.org"}, 1, "edge.acme_email is set in config.yaml (line " + strconv.Itoa(line) + "); change it there"},
		{[]string{"set", "auth.username", "x"}, 1, "auth.username can only be set in config.yaml"},
		{[]string{"set", "ip_allowlist", "[10.0.0.0/8]"}, 1, "ip_allowlist can only be set in config.yaml"},
		{[]string{"set", "edge.dns01_credentials", "[]"}, 1, "edge.dns01_credentials can only be set in config.yaml"},
		{[]string{"unset", "encryption_key"}, 1, "encryption_key can only be set in config.yaml"},
		{[]string{"set", "monitor.pol_interval", "1m"}, 2, "monitor.poll_interval"},
		{[]string{"set", "edge.dns01.credential", "cf"}, 2, "edge.dns01"},
	}
	for _, tc := range cases {
		out, errOut, code := cliSettingsRun(t, append(tc.args, "--config", cfgPath)...)
		if code != tc.code || !strings.Contains(errOut, tc.want) {
			t.Errorf("%v: exit %d (want %d), want %q in\n%s%s", tc.args, code, tc.code, tc.want, out, errOut)
		}
	}
	if vs := cliSettingsVersions(t, dataDir, effTestKey(t)); len(vs) != 0 {
		t.Errorf("a refused write stored %d versions", len(vs))
	}
}

func TestSettingsRefusedValueStoresNothingAndShowsNoValue(t *testing.T) {
	cfgPath, dataDir := cliSettingsHost(t)
	const marker = "Zq7markerQ"
	cases := [][]string{
		{"set", "backups.helper_image", "bad image " + marker},                 // Effective refuses it
		{"set", "edge.dns01", "{credential: " + strings.ToLower(marker) + "}"}, // names no credential
		{"set", "monitor.poll_interval", marker},                               // not a duration
		{"set", "alerting.enabled", `"` + marker + `"`},                        // not a boolean
		{"set", "edge.trusted_proxies", "[" + marker + "]"},                    // not [] or [cloudflare]
	}
	for _, args := range cases {
		out, errOut, code := cliSettingsRun(t, append(args, "--config", cfgPath)...)
		if code != 1 {
			t.Errorf("%v: exit %d\n%s%s", args, code, out, errOut)
		}
		if strings.Contains(strings.ToLower(out+errOut), strings.ToLower(marker)) {
			t.Errorf("%v: the value is in the output:\n%s%s", args, out, errOut)
		}
	}
	if vs := cliSettingsVersions(t, dataDir, effTestKey(t)); len(vs) != 0 {
		t.Errorf("a refused write stored %d versions", len(vs))
	}
}

func TestSettingsWritersNeedADatabase(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	_, errOut, code := cliSettingsRun(t, "set", "monitor.poll_interval", "45s", "--config", cfgPath)
	if code != 1 || !strings.Contains(errOut, "no database yet") {
		t.Errorf("exit %d\n%s", code, errOut)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "mooring.db")); err == nil {
		t.Error("a writer created the database")
	}
	// readers work without one
	if out, errOut, code := cliSettingsRun(t, "list", "--config", cfgPath); code != 0 || !strings.Contains(out, "no database yet") {
		t.Errorf("list: exit %d\n%s%s", code, out, errOut)
	}
}

func TestSettingsImportAndExport(t *testing.T) {
	cfgPath, dataDir := cliSettingsHost(t)
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := write("good.yaml", "# exported\nserver:\n  build_concurrency: serial\nmonitor:\n  poll_interval: 2m\n")
	out, errOut, code := cliSettingsRun(t, "import", good, "--config", cfgPath)
	if code != 0 {
		t.Fatalf("import: exit %d\n%s%s", code, out, errOut)
	}
	vs := cliSettingsVersions(t, dataDir, effTestKey(t))
	if len(vs) != 1 {
		t.Fatalf("versions %d", len(vs))
	}
	paths, err := config.ParseDocument(vs[0].Doc)
	if err != nil || strings.Join(paths, ",") != "monitor.poll_interval,server.build_concurrency" || strings.Contains(string(vs[0].Doc), "#") {
		t.Errorf("stored %q (paths %v, %v)", vs[0].Doc, paths, err)
	}

	out, _, code = cliSettingsRun(t, "export", "--config", cfgPath)
	if code != 0 || out != string(vs[0].Doc) {
		t.Errorf("export: exit %d\n%q\nwant %q", code, out, vs[0].Doc)
	}
	// the export imports back to the same document
	again := write("again.yaml", out)
	if out, errOut, code := cliSettingsRun(t, "import", again, "--config", cfgPath); code != 0 || !strings.Contains(out, "nothing changed") {
		t.Errorf("re-import: exit %d\n%s%s", code, out, errOut)
	}

	const marker = "Zq7markerQ"
	refused := []struct {
		name, body, want string
	}{
		{"fileonly.yaml", "auth:\n  username: " + marker + "\n", "only config.yaml can set this"},
		{"token.yaml", "edge:\n  dns01:\n    provider: cloudflare\n    api_token: " + marker + "\n", "edge.dns01"},
		{"filekey.yaml", "edge:\n  acme_email: " + marker + "@example.org\n", "edge.acme_email is set in config.yaml"},
		{"notyaml.yaml", "monitor: [" + marker + "\n", "not valid YAML"},
	}
	for _, tc := range refused {
		out, errOut, code := cliSettingsRun(t, "import", write(tc.name, tc.body), "--config", cfgPath)
		if code != 1 || !strings.Contains(errOut, tc.want) || strings.Contains(out+errOut, marker) {
			t.Errorf("%s: exit %d, want %q, no value:\n%s%s", tc.name, code, tc.want, out, errOut)
		}
	}
	if n := len(cliSettingsVersions(t, dataDir, effTestKey(t))); n != 1 {
		t.Errorf("refused imports stored versions: %d", n)
	}
}

func TestSettingsExportMarksOverriddenKeys(t *testing.T) {
	cfgPath, dataDir := cliSettingsHost(t)
	// stored before config.yaml set it
	cliSettingsAppend(t, dataDir, effTestKey(t), "edge:\n  acme_email: dash@example.org\n")
	out, _, code := cliSettingsRun(t, "export", "--config", cfgPath)
	if code != 0 || !strings.Contains(out, "# overridden by config.yaml") {
		t.Errorf("export: exit %d\n%s", code, out)
	}
	out, _, _ = cliSettingsRun(t, "list", "--config", cfgPath)
	if l := cliSettingsLine(out, "edge.acme_email"); !strings.Contains(l, "overrides") {
		t.Errorf("list row %q", l)
	}
}

func TestSettingsHistoryAndRestore(t *testing.T) {
	cfgPath, dataDir := cliSettingsHost(t)
	for _, kv := range [][2]string{{"monitor.poll_interval", "45s"}, {"server.build_concurrency", "serial"}} {
		if out, errOut, code := cliSettingsRun(t, "set", kv[0], kv[1], "--config", cfgPath); code != 0 {
			t.Fatalf("set: %s%s", out, errOut)
		}
	}
	out, _, code := cliSettingsRun(t, "history", "--config", cfgPath)
	if code != 0 {
		t.Fatalf("history: exit %d\n%s", code, out)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[1], "2 ") || !strings.Contains(lines[1], "server.build_concurrency") ||
		strings.Contains(lines[1], "monitor.poll_interval") || !strings.HasPrefix(lines[2], "1 ") || !strings.Contains(lines[2], "monitor.poll_interval") {
		t.Errorf("history:\n%s", out)
	}
	if out, _, _ := cliSettingsRun(t, "history", "--limit", "1", "--config", cfgPath); len(strings.Split(strings.TrimSpace(out), "\n")) != 2 {
		t.Errorf("history --limit 1:\n%s", out)
	}

	out, errOut, code := cliSettingsRun(t, "restore", "1", "--config", cfgPath)
	if code != 0 || !strings.Contains(out, "version 3") || !strings.Contains(out, "server.build_concurrency") {
		t.Fatalf("restore: exit %d\n%s%s", code, out, errOut)
	}
	vs := cliSettingsVersions(t, dataDir, effTestKey(t))
	if len(vs) != 3 || vs[0].Source != settingsstore.SourceRestore || vs[0].Note != "restored from version 1" || string(vs[0].Doc) != string(vs[2].Doc) {
		t.Errorf("after restore: %+v", vs[0])
	}
	if rows := cliRows(t, dataDir, settingsstore.AuditRestore); len(rows) != 1 || !strings.Contains(rows[0].Detail, "server.build_concurrency") {
		t.Errorf("audit: %+v", rows)
	}
	// restoring what is in force changes nothing
	if out, _, code := cliSettingsRun(t, "restore", "3", "--config", cfgPath); code != 0 || !strings.Contains(out, "nothing changed") {
		t.Errorf("restore of the newest: exit %d\n%s", code, out)
	}
}

func TestSettingsRestoreRefusesAnInvalidOrMissingVersion(t *testing.T) {
	cfgPath, dataDir := cliSettingsHost(t)
	cliSettingsAppend(t, dataDir, effTestKey(t), "monitor:\n  poll_interval: 45s\n")
	cliSettingsAppend(t, dataDir, effTestKey(t), "monitor:\n  poll_interval: 50s\n")
	cliSettingsTamper(t, dataDir, 1)
	for _, tc := range []struct{ id, want string }{{"1", "fails its integrity check"}, {"9", "no settings version 9"}} {
		_, errOut, code := cliSettingsRun(t, "restore", tc.id, "--config", cfgPath)
		if code != 1 || !strings.Contains(errOut, tc.want) {
			t.Errorf("restore %s: exit %d\n%s", tc.id, code, errOut)
		}
	}
	if n := len(cliSettingsVersions(t, dataDir, effTestKey(t))); n != 2 {
		t.Errorf("a refused restore stored a version: %d", n)
	}
	out, _, _ := cliSettingsRun(t, "history", "--config", cfgPath)
	if !regexp.MustCompile(`(?m)^1 .* FAILS `).MatchString(out) || !regexp.MustCompile(`(?m)^2 .* ok `).MatchString(out) {
		t.Errorf("history doesn't mark the version that fails its check:\n%s", out)
	}
}

func TestSettingsTamperedStore(t *testing.T) {
	cfgPath, dataDir := cliSettingsHost(t)
	cliSettingsAppend(t, dataDir, effTestKey(t), "monitor:\n  poll_interval: 45s\n")
	cliSettingsAppend(t, dataDir, effTestKey(t), "monitor:\n  poll_interval: 50s\n")
	cliSettingsTamper(t, dataDir, 2)

	out, errOut, code := cliSettingsRun(t, "list", "--config", cfgPath)
	l := cliSettingsLine(out, "monitor.poll_interval")
	if code != 0 || !strings.Contains(out, "fails its integrity check") || !strings.Contains(l, "default") || strings.Contains(l, "50s") || strings.Contains(l, "45s") {
		t.Errorf("list: exit %d, row %q\n%s%s", code, l, out, errOut)
	}
	out, _, code = cliSettingsRun(t, "get", "monitor.poll_interval", "--config", cfgPath)
	if code != 0 || !strings.Contains(out, "fails its integrity check") || strings.Contains(out, "50s") {
		t.Errorf("get: exit %d\n%s", code, out)
	}
	if _, errOut, code := cliSettingsRun(t, "export", "--config", cfgPath); code != 1 || !strings.Contains(errOut, "integrity check") {
		t.Errorf("export: exit %d\n%s", code, errOut)
	}

	dir := t.TempDir()
	doc := filepath.Join(dir, "doc.yaml")
	if err := os.WriteFile(doc, []byte("monitor:\n  poll_interval: 1m\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"set", "monitor.poll_interval", "1m"},
		{"unset", "monitor.poll_interval"},
		{"import", doc},
		{"adopt", "--yes"},
	} {
		_, errOut, code := cliSettingsRun(t, append(args, "--config", cfgPath)...)
		if code != 1 || !strings.Contains(errOut, "the stored settings fail their integrity check: run `sudo mooring settings verify`") {
			t.Errorf("%v: exit %d\n%s", args, code, errOut)
		}
	}
	if n := len(cliSettingsVersions(t, dataDir, effTestKey(t))); n != 2 {
		t.Fatalf("refused writers stored versions: %d", n)
	}

	out, errOut, code = cliSettingsRun(t, "reset", "--config", cfgPath)
	if code != 0 || !strings.Contains(out, "version 3") || !strings.Contains(out, restartCommand) {
		t.Fatalf("reset: exit %d\n%s%s", code, out, errOut)
	}
	vs := cliSettingsVersions(t, dataDir, effTestKey(t))
	if vs[0].Source != settingsstore.SourceReset || len(vs[0].Doc) != 0 || !vs[0].Valid {
		t.Errorf("reset stored %+v", vs[0])
	}
	if rows := cliRows(t, dataDir, settingsstore.AuditReset); len(rows) != 1 {
		t.Errorf("audit: %+v", rows)
	}
	out, _, code = cliSettingsRun(t, "list", "--config", cfgPath)
	if code != 0 || strings.Contains(out, "integrity") || !strings.Contains(out, "version 3") {
		t.Errorf("list after reset: exit %d\n%s", code, out)
	}
	if out, _, code := cliSettingsRun(t, "verify", "--config", cfgPath); code != 0 {
		t.Errorf("verify after reset: exit %d\n%s", code, out)
	}
}

func TestSettingsRestoreAValidVersionOverATamperedOne(t *testing.T) {
	cfgPath, dataDir := cliSettingsHost(t)
	cliSettingsAppend(t, dataDir, effTestKey(t), "monitor:\n  poll_interval: 45s\n")
	cliSettingsAppend(t, dataDir, effTestKey(t), "monitor:\n  poll_interval: 50s\n")
	cliSettingsTamper(t, dataDir, 2)
	out, errOut, code := cliSettingsRun(t, "restore", "1", "--config", cfgPath)
	if code != 0 || !strings.Contains(out, "version 3") {
		t.Fatalf("restore: exit %d\n%s%s", code, out, errOut)
	}
	out, _, _ = cliSettingsRun(t, "get", "monitor.poll_interval", "--config", cfgPath)
	if !strings.Contains(out, "monitor.poll_interval: 45s") {
		t.Errorf("get after restore:\n%s", out)
	}
}

func TestSettingsVerify(t *testing.T) {
	t.Run("nothing stored", func(t *testing.T) {
		cfgPath, _ := cliSettingsHost(t)
		if out, _, code := cliSettingsRun(t, "verify", "--config", cfgPath); code != 0 || !strings.Contains(out, "accepted") {
			t.Errorf("exit %d\n%s", code, out)
		}
	})
	t.Run("an older version fails, the newest verifies", func(t *testing.T) {
		cfgPath, dataDir := cliSettingsHost(t)
		cliSettingsAppend(t, dataDir, effTestKey(t), "monitor:\n  poll_interval: 45s\n")
		cliSettingsAppend(t, dataDir, effTestKey(t), "monitor:\n  poll_interval: 50s\n")
		cliSettingsTamper(t, dataDir, 1)
		out, _, code := cliSettingsRun(t, "verify", "--config", cfgPath)
		if code != 0 || !regexp.MustCompile(`(?m)^version 1 .*FAILS`).MatchString(out) {
			t.Errorf("exit %d\n%s", code, out)
		}
	})
	t.Run("the newest fails", func(t *testing.T) {
		cfgPath, dataDir := cliSettingsHost(t)
		cliSettingsAppend(t, dataDir, effTestKey(t), "monitor:\n  poll_interval: 45s\n")
		cliSettingsTamper(t, dataDir, 1)
		if out, _, code := cliSettingsRun(t, "verify", "--config", cfgPath); code != 1 || !strings.Contains(out, "restore") {
			t.Errorf("exit %d\n%s", code, out)
		}
	})
	t.Run("the effective config is refused", func(t *testing.T) {
		cfgPath, dataDir := cliSettingsHost(t)
		cliSettingsAppend(t, dataDir, effTestKey(t), "edge:\n  base_domain: example.org\n  dns01:\n    credential: nope\n")
		out, _, code := cliSettingsRun(t, "verify", "--config", cfgPath)
		if code != 1 || !strings.Contains(out, "refused") || !strings.Contains(out, "dashboard settings") {
			t.Errorf("exit %d\n%s", code, out)
		}
		// unsetting the value that causes it is how out
		if out, errOut, code := cliSettingsRun(t, "unset", "edge.dns01", "--config", cfgPath); code != 0 {
			t.Fatalf("unset: exit %d\n%s%s", code, out, errOut)
		}
		if out, _, code := cliSettingsRun(t, "verify", "--config", cfgPath); code != 0 {
			t.Errorf("after unset: exit %d\n%s", code, out)
		}
	})
}

func TestSettingsDuringAKeyChange(t *testing.T) {
	cfgPath, dataDir := cliSettingsHost(t)
	sealKeyCheck(t, dataDir, rotOldKey)
	cliSettingsAppend(t, dataDir, rotOldKey, "monitor:\n  poll_interval: 45s\n")
	db := openTestDB(t, dataDir)
	if err := writeKeyChange(db, keyChange{From: keyFingerprint(rotOldKey), To: keyFingerprint(rotNewKey), State: keyChangeMoving}); err != nil {
		t.Fatal(err)
	}
	db.Close()
	setKeys(t, cfgPath, rotNewKey, rotOldKey)

	for _, args := range [][]string{{"set", "monitor.poll_interval", "1m"}, {"reset"}, {"restore", "1"}, {"adopt", "--yes"}} {
		_, errOut, code := cliSettingsRun(t, append(args, "--config", cfgPath)...)
		if code != 1 || !strings.Contains(errOut, "encryption_key") {
			t.Errorf("%v during a key change: exit %d\n%s", args, code, errOut)
		}
	}
	if n := len(cliSettingsVersions(t, dataDir, rotOldKey)); n != 1 {
		t.Errorf("a refused writer stored a version: %d", n)
	}
	for _, args := range [][]string{{"list"}, {"get", "monitor.poll_interval"}, {"history"}, {"verify"}, {"export"}} {
		out, errOut, code := cliSettingsRun(t, append(args, "--config", cfgPath)...)
		if code != 0 || strings.Contains(out, "integrity") {
			t.Errorf("%v during a key change: exit %d\n%s%s", args, code, out, errOut)
		}
	}
	if out, _, _ := cliSettingsRun(t, "get", "monitor.poll_interval", "--config", cfgPath); !strings.Contains(out, "45s") {
		t.Errorf("get:\n%s", out)
	}
}

func TestSettingsWrongKeyIsNotCalledTampering(t *testing.T) {
	cfgPath, dataDir := cliSettingsHost(t)
	sealKeyCheck(t, dataDir, rotOldKey)
	cliSettingsAppend(t, dataDir, rotOldKey, "monitor:\n  poll_interval: 45s\n")
	setKeys(t, cfgPath, rotOtherKey, nil)
	out, _, code := cliSettingsRun(t, "verify", "--config", cfgPath)
	if code != 1 || !strings.Contains(out, "does not open this database's key check") {
		t.Errorf("verify: exit %d\n%s", code, out)
	}
	if out, _, _ := cliSettingsRun(t, "list", "--config", cfgPath); !strings.Contains(out, "does not open this database's key check") {
		t.Errorf("list:\n%s", out)
	}
}

func TestSettingsReadersLeaveTheDatabaseAsItWas(t *testing.T) {
	cfgPath, dataDir := cliSettingsHost(t)
	if _, errOut, code := cliSettingsRun(t, "set", "monitor.poll_interval", "45s", "--config", cfgPath); code != 0 {
		t.Fatal(errOut)
	}
	cliSettingsAppend(t, dataDir, effTestKey(t), "monitor:\n  poll_interval: 50s\n")
	dbPath := filepath.Join(dataDir, "mooring.db")
	before, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	sides := func() []string {
		var s []string
		for _, side := range []string{"-wal", "-shm", "-journal"} {
			if _, err := os.Stat(dbPath + side); err == nil {
				s = append(s, side)
			}
		}
		return s
	}
	if s := sides(); len(s) != 0 {
		t.Fatalf("fixture: %v beside the database", s)
	}
	for _, args := range [][]string{{"list"}, {"get", "monitor.poll_interval"}, {"export"}, {"history"}, {"verify"}, {"adopt"}, {"show", "1"}} {
		if out, errOut, code := cliSettingsRun(t, append(args, "--config", cfgPath)...); code != 0 {
			t.Errorf("%v: exit %d\n%s%s", args, code, out, errOut)
		}
		after, err := os.ReadFile(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(before, after) {
			t.Errorf("%v changed the database", args)
		}
		if s := sides(); len(s) != 0 {
			t.Errorf("%v left %v beside the database", args, s)
		}
	}
}

func TestSettingsReadersWhileTheServiceHasTheDatabaseOpen(t *testing.T) {
	cfgPath, dataDir := cliSettingsHost(t)
	cliSettingsAppend(t, dataDir, effTestKey(t), "monitor:\n  poll_interval: 45s\n")
	db := openTestDB(t, dataDir) // the service: its -wal and -shm are there
	defer db.Close()
	if _, err := db.Exec(`UPDATE settings SET value = value WHERE key = 'none'`); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"history"}, {"verify"}, {"get", "monitor.poll_interval"}, {"show", "1"}} {
		if out, errOut, code := cliSettingsRun(t, append(args, "--config", cfgPath)...); code != 0 || (args[0] == "get" && !strings.Contains(out, "45s")) {
			t.Errorf("%v: exit %d\n%s%s", args, code, out, errOut)
		}
	}
}

func TestSettingsAppendConflictIsRetriedOnce(t *testing.T) {
	cfgPath, dataDir := cliSettingsHost(t)
	calls := 0
	cliSettingsBeforeAppend = func() {
		calls++
		cliSettingsAppend(t, dataDir, effTestKey(t), "server:\n  build_concurrency: "+[]string{"serial", "parallel"}[calls%2]+"\n")
	}
	t.Cleanup(func() { cliSettingsBeforeAppend = nil })
	_, errOut, code := cliSettingsRun(t, "set", "monitor.poll_interval", "45s", "--config", cfgPath)
	if code != 1 || calls != 2 || !strings.Contains(errOut, "changed while") {
		t.Errorf("always conflicting: exit %d, %d tries\n%s", code, calls, errOut)
	}

	calls = 0
	cliSettingsBeforeAppend = func() {
		calls++
		if calls == 1 {
			cliSettingsAppend(t, dataDir, effTestKey(t), "server:\n  build_concurrency: parallel\n")
		}
	}
	out, errOut, code := cliSettingsRun(t, "set", "monitor.poll_interval", "45s", "--config", cfgPath)
	if code != 0 || calls != 2 {
		t.Fatalf("one conflict: exit %d, %d tries\n%s%s", code, calls, out, errOut)
	}
	vs := cliSettingsVersions(t, dataDir, effTestKey(t))
	paths, _ := config.ParseDocument(vs[0].Doc)
	if strings.Join(paths, ",") != "monitor.poll_interval,server.build_concurrency" {
		t.Errorf("the retry lost the other save: %q", vs[0].Doc)
	}
}

func TestSettingsUsage(t *testing.T) {
	cfgPath, _ := cliSettingsHost(t)
	for _, args := range [][]string{
		{},
		{"frobnicate"},
		{"set", "monitor.poll_interval"},
		{"get"},
		{"list", "extra"},
		{"restore", "abc"},
		{"restore", "0"},
		{"history", "--limit", "0"},
		{"history", "--limit", "x"},
		{"list", "--section", "nope"},
		{"list", "--yes"},
		{"set", "--bogus", "a", "b"},
		{"list", "--config"},
	} {
		if _, errOut, code := cliSettingsRun(t, append(args, "--config", cfgPath)...); code != 2 {
			t.Errorf("%v: exit %d\n%s", args, code, errOut)
		}
	}
	if out, _, code := cliSettingsRun(t, "list", "--section", "start_gate", "--config", cfgPath); code != 0 ||
		!strings.Contains(out, "server.start_gate.enabled") || strings.Contains(out, "monitor.poll_interval") {
		t.Errorf("--section: exit %d\n%s", code, out)
	}
	if out, _, code := cliSettingsRun(t, "help"); code != 0 || !strings.Contains(out, "adopt") {
		t.Errorf("help: exit %d\n%s", code, out)
	}
}

// adoptLinesRe reads the lines adopt tells the operator to delete.
var adoptLinesRe = regexp.MustCompile(`(?m)^  lines? ([0-9]+)(?:-([0-9]+))?\s`)

func TestSettingsAdopt(t *testing.T) {
	cfgPath, dataDir := cliSettingsHost(t)
	const marker = "Zq7markerQ"
	raw := mustReadFile(t, cfgPath)
	raw = strings.Replace(raw, "  mode: \"managed\"\n", "  mode: \"managed\"\n  base_domain: example.org\n  dns01:\n    provider: cloudflare\n    api_token: \""+marker+"\"\n", 1)
	raw += "monitor:\n  poll_interval: 45s\n  metrics_retention: 7d\n"
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	// an inline token is never shown
	for _, args := range [][]string{{"list"}, {"get", "edge.dns01"}, {"verify"}} {
		out, errOut, _ := cliSettingsRun(t, append(args, "--config", cfgPath)...)
		if strings.Contains(out+errOut, marker) {
			t.Errorf("%v shows the inline api_token:\n%s%s", args, out, errOut)
		}
		if args[0] == "get" && !strings.Contains(out, "provider: cloudflare") {
			t.Errorf("get edge.dns01:\n%s", out)
		}
	}

	// without --yes: the plan only
	out, errOut, code := cliSettingsRun(t, "adopt", "--config", cfgPath)
	if code != 0 || !strings.Contains(out, "--yes") || strings.Contains(out+errOut, marker) {
		t.Fatalf("adopt: exit %d\n%s%s", code, out, errOut)
	}
	if n := len(cliSettingsVersions(t, dataDir, effTestKey(t))); n != 0 {
		t.Fatalf("adopt without --yes stored %d versions", n)
	}

	out, errOut, code = cliSettingsRun(t, "adopt", "--yes", "--config", cfgPath)
	if code != 0 || strings.Contains(out+errOut, marker) {
		t.Fatalf("adopt --yes: exit %d\n%s%s", code, out, errOut)
	}
	vs := cliSettingsVersions(t, dataDir, effTestKey(t))
	if len(vs) != 1 {
		t.Fatalf("versions %d", len(vs))
	}
	paths, err := config.ParseDocument(vs[0].Doc)
	want := "monitor.poll_interval,monitor.metrics_retention,edge.acme_email,edge.acme_ca,edge.base_domain"
	if err != nil || strings.Join(paths, ",") != want {
		t.Errorf("adopted %v (%v), want %s", paths, err, want)
	}
	if !strings.Contains(out, "edge.dns01") || !strings.Contains(out, "api_token") {
		t.Errorf("the inline-token dns01 is not listed as skipped:\n%s", out)
	}
	if rows := cliRows(t, dataDir, settingsstore.AuditAdopt); len(rows) != 1 || strings.Contains(rows[0].Detail, "example") {
		t.Errorf("audit: %+v", rows)
	}

	// deleting exactly the lines adopt names leaves the same settings, now from the dashboard
	ms := adoptLinesRe.FindAllStringSubmatch(out, -1)
	if len(ms) == 0 {
		t.Fatalf("no lines to delete in:\n%s", out)
	}
	del := map[int]bool{}
	for _, m := range ms {
		from, _ := strconv.Atoi(m[1])
		to := from
		if m[2] != "" {
			to, _ = strconv.Atoi(m[2])
		}
		for l := from; l <= to; l++ {
			del[l] = true
		}
	}
	var keep []string
	for i, l := range strings.Split(raw, "\n") {
		if !del[i+1] {
			keep = append(keep, l)
		}
	}
	after := strings.Join(keep, "\n")
	for _, gone := range []string{"acme_email", "acme_ca", "base_domain", "monitor:", "poll_interval", "metrics_retention"} {
		if strings.Contains(after, gone) {
			t.Errorf("%q is still in config.yaml after deleting the lines:\n%s", gone, after)
		}
	}
	if !strings.Contains(after, "api_token") || !strings.Contains(after, "mode:") {
		t.Errorf("a line that must stay was deleted:\n%s", after)
	}
	if err := os.WriteFile(cfgPath, []byte(after), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, _, code := cliSettingsRun(t, "verify", "--config", cfgPath); code != 0 {
		t.Errorf("verify after deleting the lines: exit %d\n%s", code, out)
	}
	out, _, _ = cliSettingsRun(t, "list", "--config", cfgPath)
	for _, p := range strings.Split(want, ",") {
		if l := cliSettingsLine(out, p); !strings.Contains(l, "dashboard") {
			t.Errorf("%s row after the move: %q", p, l)
		}
	}
	if l := cliSettingsLine(out, "monitor.poll_interval"); !strings.Contains(l, "45s") {
		t.Errorf("poll interval row %q", l)
	}
}
