package config

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/yamldiag"
)

// marker is planted in values; no error text may hold it.
const marker = "ZQXplantedcanary"

func mustDocErr(t *testing.T, name string, err error) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: accepted", name)
		return
	}
	if !errors.Is(err, ErrDocument) {
		t.Errorf("%s: error does not wrap ErrDocument: %v", name, err)
	}
	if strings.Contains(strings.ToLower(err.Error()), strings.ToLower(marker)) {
		t.Errorf("%s: the error shows a value: %v", name, err)
	}
}

func TestParseDocumentAccepts(t *testing.T) {
	for _, doc := range []string{"", " \n", "# only a comment\n", "{}"} {
		paths, err := ParseDocument([]byte(doc))
		if err != nil || len(paths) != 0 {
			t.Errorf("%q: %v %v", doc, paths, err)
		}
	}
	if paths, err := ParseDocument(nil); err != nil || len(paths) != 0 {
		t.Errorf("nil: %v %v", paths, err)
	}
	doc := `security_logs:
  pii:
    drop_fields: [card, ssn]
edge:
  dns01: {credential: cf}
  trusted_proxies: [cloudflare]
  base_domains:
    - name: stg
      domain: stg.example.net
      dns01:
        credential: r53
      catch_all: true
    - name: prod
      domain: prod.example.net
  acme_email: "a@example.com"
session:
  idle_timeout: 30m
server:
  start_gate:
    enabled: false
  version_check_enabled: true
git:
  poll_interval: 0s
`
	paths, err := ParseDocument([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"session.idle_timeout", "git.poll_interval", "edge.acme_email", "edge.dns01", "edge.base_domains", "edge.trusted_proxies",
		"server.version_check_enabled", "server.start_gate.enabled", "security_logs.pii.drop_fields"}
	if !slices.Equal(paths, want) {
		t.Errorf("paths in Movable order:\n got %v\nwant %v", paths, want)
	}
}

// A document holds Movable keys only, each whole, in the forms a document may hold.
func TestParseDocumentRefuses(t *testing.T) {
	for name, doc := range map[string]string{
		"a file-only key":                    "encryption_key: " + marker + "\n",
		"a file-only key under edge":         "edge:\n  mode: external\n",
		"dns01 credentials":                  "edge:\n  dns01_credentials:\n    - name: cf\n      provider: cloudflare\n      api_token: " + marker + "\n",
		"the top-level trusted proxies":      "trusted_proxies: [\"10.0.0.1\"]\n",
		"settings_lock":                      "settings_lock: none\n",
		"admin":                              "admin:\n  subdomain: admin\n",
		"backups.s3":                         "backups:\n  s3:\n    bucket: " + marker + "\n",
		"security_logs.archive.s3":           "security_logs:\n  archive:\n    s3:\n      secret_access_key: " + marker + "\n",
		"host log path":                      "security_logs:\n  host_logs:\n    auth_log: /x\n",
		"client_ip_header":                   "edge:\n  client_ip_header: X-Real-IP\n",
		"an unknown key":                     marker + ": 1\n",
		"an unknown key under edge":          "edge:\n  " + marker + ": 1\n",
		"an unknown key in a base domain":    "edge:\n  base_domains:\n    - name: a\n      domain: a.example.com\n      " + marker + ": x\n",
		"an inline api_token":                "edge:\n  dns01:\n    api_token: " + marker + "\n",
		"an inline provider":                 "edge:\n  dns01:\n    provider: " + marker + "\n",
		"credential and token":               "edge:\n  dns01:\n    credential: cf\n    api_token: " + marker + "\n",
		"a base domain's api_token":          "edge:\n  base_domains:\n    - name: a\n      domain: a.example.com\n      dns01:\n        provider: cloudflare\n        api_token: " + marker + "\n",
		"a bad credential name":              "edge:\n  dns01:\n    credential: \"" + marker + "\"\n",
		"an empty dns01":                     "edge:\n  dns01: {}\n",
		"a proxy CIDR":                       "edge:\n  trusted_proxies: [\"10.0.0.0/8\"]\n",
		"cloudflare and a CIDR":              "edge:\n  trusted_proxies: [cloudflare, \"203.0.113.7\"]\n",
		"Cloudflare capitalised":             "edge:\n  trusted_proxies: [Cloudflare]\n",
		"a proxy marker":                     "edge:\n  trusted_proxies: [" + marker + "]\n",
		"an anchor":                          "session:\n  idle_timeout: &a 30m\n  absolute_timeout: *a\n",
		"an alias":                           "edge:\n  acme_email: *x\n",
		"a merge key":                        "session:\n  <<: {idle_timeout: 30m}\n",
		"a tag":                              "edge:\n  acme_email: !!str " + marker + "\n",
		"a custom tag":                       "edge:\n  acme_email: !secret " + marker + "\n",
		"two documents":                      "session:\n  idle_timeout: 30m\n---\nsession:\n  idle_timeout: 40m\n",
		"an empty second document":           "session:\n  idle_timeout: 30m\n---\n",
		"a list root":                        "- " + marker + "\n",
		"a scalar root":                      marker + "\n",
		"a null root":                        "null\n",
		"a null value":                       "edge:\n  acme_email:\n",
		"a null section":                     "edge:\n",
		"a section that is not a mapping":    "edge: " + marker + "\n",
		"a key path written dotted":          "edge.acme_email: a@example.com\n",
		"not a duration":                     "session:\n  idle_timeout: " + marker + "\n",
		"a quoted boolean":                   "server:\n  disk_gc_enabled: \"true\"\n",
		"not a number":                       "server:\n  disk_gc_threshold: " + marker + "\n",
		"a list for a string":                "edge:\n  acme_email: [" + marker + "]\n",
		"a mapping for a list":               "security_logs:\n  pii:\n    drop_fields: {a: " + marker + "}\n",
		"a key written twice":                "session:\n  idle_timeout: 30m\n  idle_timeout: 40m\n",
		"a section written twice":            "session:\n  idle_timeout: 30m\nsession:\n  absolute_timeout: 1h\n",
		"not YAML":                           "edge: [" + marker + "\n",
		"a key that is a list":               "[a]: 1\n",
		"a duplicate in a base domain":       "edge:\n  base_domains:\n    - name: a\n      name: b\n",
		"base_domains not a list":            "edge:\n  base_domains: " + marker + "\n",
		"a whole movable object split":       "edge:\n  dns01:\n    credential: cf\n  dns01.credential: x\n",
		"tab indentation":                    "edge:\n\tacme_email: " + marker + "\n",
		"a value under a movable scalar key": "session:\n  idle_timeout:\n    x: " + marker + "\n",
	} {
		_, err := ParseDocument([]byte(doc))
		mustDocErr(t, name, err)
	}
	big := "edge:\n  acme_email: \"" + strings.Repeat("x", MaxDocumentBytes) + "\"\n"
	_, err := ParseDocument([]byte(big))
	mustDocErr(t, "a document over MaxDocumentBytes", err)
	if err != nil && !strings.Contains(err.Error(), "256 KiB") {
		t.Errorf("oversize: %v", err)
	}
	// The key it is about is named.
	_, err = ParseDocument([]byte("edge:\n  dns01:\n    api_token: x\n"))
	if err == nil || !strings.Contains(err.Error(), "edge.dns01") {
		t.Errorf("dns01 refusal does not name the key: %v", err)
	}
	_, err = ParseDocument([]byte("encryption_key: x\n"))
	if err == nil || !strings.Contains(err.Error(), "encryption_key") || !strings.Contains(err.Error(), "only config.yaml") {
		t.Errorf("file-only refusal: %v", err)
	}
}

// Effective never takes a file-only key from a document, whatever the document says.
func TestEffectiveRefusesSmuggling(t *testing.T) {
	file := validYAML(t, "")
	for _, doc := range []string{
		"encryption_key: \"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\"\n",
		"ip_allowlist: [\"0.0.0.0/0\"]\n",
		"bind_addr: \"127.0.0.1:9999\"\n",
		"auth:\n  username: intruder\n",
		"edge:\n  mode: external\n",
		"edge:\n  client_ip_header: X-Evil\n",
		"edge:\n  trusted_proxies: [\"0.0.0.0/1\"]\n",
		"edge:\n  dns01_credentials:\n    - name: cf\n      provider: cloudflare\n      api_token: t\n",
		"settings_lock: none\n",
		"data_dir: /tmp/x\n",
		"server:\n  file_roots:\n    - name: root\n      path: /\n",
		"session:\n  idle_timeout: 30m\nedge:\n  cas:\n    - name: evil\n      directory_url: https://evil.example/d\n",
	} {
		cfg, _, err := Effective([]byte(file), []byte(doc), "config.yaml")
		if !errors.Is(err, ErrDocument) || cfg != nil {
			t.Errorf("%q: Effective = %v, %v; want an ErrDocument refusal", doc, cfg != nil, err)
		}
	}
}

func TestDocumentSetUnsetCanonical(t *testing.T) {
	set := func(doc []byte, path, value string) []byte {
		t.Helper()
		out, err := DocumentSet(doc, path, value)
		if err != nil {
			t.Fatalf("DocumentSet(%s, %q): %v", path, value, err)
		}
		if _, err := ParseDocument(out); err != nil {
			t.Fatalf("DocumentSet's result is refused: %v\n%s", err, out)
		}
		return out
	}
	a := set(set(set(nil, "monitor.poll_interval", "30s"), "edge.acme_email", "a@example.com"), "session.idle_timeout", "30m")
	b := set(set(set(nil, "session.idle_timeout", "1800s"), "monitor.poll_interval", "\"30s\""), "edge.acme_email", "\"a@example.com\"")
	if !bytes.Equal(a, b) {
		t.Errorf("equal settings, different bytes:\n%s---\n%s", a, b)
	}
	want := "session:\n  idle_timeout: 30m\nmonitor:\n  poll_interval: 30s\nedge:\n  acme_email: a@example.com\n"
	if string(a) != want {
		t.Errorf("canonical form:\n%s\nwant\n%s", a, want)
	}
	// Setting again replaces; Get reads it back in the canonical form.
	a = set(a, "session.idle_timeout", "2h")
	if v, ok, err := DocumentGet(a, "session.idle_timeout"); err != nil || !ok || v != "2h" {
		t.Errorf("Get = %q %v %v", v, ok, err)
	}
	if v, ok, err := DocumentGet(a, "edge.base_domain"); err != nil || ok || v != "" {
		t.Errorf("Get of an unset key = %q %v %v", v, ok, err)
	}
	// Lists and objects.
	a = set(a, "edge.trusted_proxies", "[cloudflare]")
	a = set(a, "edge.base_domains", "- name: stg\n  domain: stg.example.net\n  dns01: {credential: cf}\n  catch_all: true\n- {name: b, domain: b.example.net, catch_all: false}\n")
	a = set(a, "edge.dns01", "{credential: cf}")
	a = set(a, "security_logs.pii.drop_fields", "[]")
	a = set(a, "server.start_gate.enabled", "false")
	a = set(a, "server.disk_gc_threshold", "80")
	a = set(a, "edge.acme_email", "\"true\"")
	for path, want := range map[string]string{
		"edge.trusted_proxies":          "[cloudflare]",
		"edge.base_domains":             "- name: stg\n  domain: stg.example.net\n  dns01:\n    credential: cf\n  catch_all: true\n- name: b\n  domain: b.example.net",
		"edge.dns01":                    "credential: cf",
		"security_logs.pii.drop_fields": "[]",
		"server.start_gate.enabled":     "false",
		"server.disk_gc_threshold":      "80",
		"edge.acme_email":               `"true"`,
	} {
		v, ok, err := DocumentGet(a, path)
		if err != nil || !ok || v != want {
			t.Errorf("Get(%s) = %q %v %v; want %q", path, v, ok, err, want)
			continue
		}
		// Get's text sets the same value again: the bytes don't change.
		if again := set(a, path, v); !bytes.Equal(again, a) {
			t.Errorf("Set(Get(%s)) changed the document:\n%s---\n%s", path, a, again)
		}
	}
	// Unset removes; unsetting what isn't set is no error; the last key gone is the empty document.
	a2, err := DocumentUnset(a, "edge.base_domains")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := DocumentGet(a2, "edge.base_domains"); ok {
		t.Error("Unset left the key")
	}
	if a3, err := DocumentUnset(a2, "edge.base_domains"); err != nil || !bytes.Equal(a3, a2) {
		t.Errorf("unsetting an unset key: %v", err)
	}
	one := set(nil, "edge.l4_enabled", "true")
	if empty, err := DocumentUnset(one, "edge.l4_enabled"); err != nil || len(empty) != 0 {
		t.Errorf("unsetting the only key = %q, %v", empty, err)
	}
	// A path that isn't Movable, a value a document may not hold, an invalid value: ErrDocument.
	for _, c := range []struct{ path, value string }{
		{"encryption_key", "x"}, {"edge.mode", "external"}, {"edge.dns01_credentials", "[]"}, {marker, "1"},
		{"edge.dns01", "{provider: cloudflare, api_token: " + marker + "}"}, {"edge.trusted_proxies", "[\"10.0.0.0/8\"]"},
		{"session.idle_timeout", marker}, {"server.disk_gc_threshold", marker}, {"edge.acme_email", ""}, {"edge.acme_email", "~"},
		{"edge.acme_email", "&a x"}, {"edge.acme_email", "!!str " + marker}, {"edge.acme_email", "a\n---\nb"}, {"edge.acme_email", "[" + marker},
		{"edge.base_domains", "- name: a\n  " + marker + ": x\n"},
	} {
		_, err := DocumentSet(nil, c.path, c.value)
		mustDocErr(t, "Set "+c.path+" "+c.value, err)
	}
	_, err = DocumentUnset(nil, "encryption_key")
	mustDocErr(t, "Unset of a file-only key", err)
	_, _, err = DocumentGet(nil, "encryption_key")
	mustDocErr(t, "Get of a file-only key", err)
	_, err = DocumentSet([]byte("encryption_key: "+marker+"\n"), "edge.acme_email", "a@example.com")
	mustDocErr(t, "Set on a refused document", err)
	// A document over the cap after the change is refused.
	_, err = DocumentSet(nil, "edge.acme_email", "\""+strings.Repeat("x", MaxDocumentBytes)+"\"")
	mustDocErr(t, "Set past the cap", err)
}

func TestDocumentChanged(t *testing.T) {
	old := []byte("session:\n  idle_timeout: 30m\nedge:\n  acme_email: a@example.com\n  trusted_proxies: [cloudflare]\nmonitor:\n  poll_interval: 10s\n")
	updated := []byte("monitor:\n  poll_interval: \"10s\"\nsession:\n  idle_timeout: 1800s\nedge:\n  acme_email: b@example.com\n  l4_enabled: true\n")
	got, err := DocumentChanged(old, updated)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"edge.acme_email", "edge.l4_enabled", "edge.trusted_proxies"}; !slices.Equal(got, want) {
		t.Errorf("changed = %v, want %v", got, want)
	}
	if got, err := DocumentChanged(nil, nil); err != nil || len(got) != 0 {
		t.Errorf("two empty documents: %v %v", got, err)
	}
	_, err = DocumentChanged([]byte("encryption_key: x\n"), nil)
	mustDocErr(t, "Changed with a refused document", err)
}

func TestDocumentExport(t *testing.T) {
	doc := []byte("session:\n  idle_timeout: 30m\nedge:\n  acme_email: a@example.com\n  base_domains:\n    - name: stg\n      domain: stg.example.net\nmonitor:\n  poll_interval: 30s\n")
	file := []byte(validYAML(t, "monitor:\n  poll_interval: 20s\n  metrics_retention: 3d\n"))
	out, err := DocumentExport(doc, file)
	if err != nil {
		t.Fatal(err)
	}
	want := "session:\n  idle_timeout: 30m\n" +
		"# monitor:\n  # overridden by config.yaml\n  # poll_interval: 30s\n" +
		"edge:\n  # overridden by config.yaml\n  # acme_email: a@example.com\n  base_domains:\n    - name: stg\n      domain: stg.example.net\n"
	if string(out) != want {
		t.Errorf("export:\n%s\nwant\n%s", out, want)
	}
	// What isn't commented out is a config.yaml fragment with the document's values.
	var frag Config
	if err := yamlStrict(out, &frag); err != nil {
		t.Fatalf("the export is not config.yaml keys: %v", err)
	}
	if frag.Session.IdleTimeout.D().String() != "30m0s" || len(frag.Edge.BaseDomains) != 1 || frag.Edge.ACMEEmail != "" || frag.Monitor.PollInterval != 0 {
		t.Errorf("fragment = %+v", frag)
	}
	// Without a file nothing is overridden: the export is the document.
	out, err = DocumentExport(doc, nil)
	if err != nil {
		t.Fatal(err)
	}
	canon, err := DocumentUnset(doc, "edge.l4_enabled")
	if err != nil || !bytes.Equal(out, canon) {
		t.Errorf("export without a file:\n%s\nwant\n%s (%v)", out, canon, err)
	}
	if out, err := DocumentExport(nil, file); err != nil || len(out) != 0 {
		t.Errorf("export of no settings = %q, %v", out, err)
	}
	_, err = DocumentExport([]byte("encryption_key: x\n"), nil)
	mustDocErr(t, "Export of a refused document", err)
}

func TestDocumentFromFile(t *testing.T) {
	file := validYAML(t, "  base_domain: apps.example.com\n  dns01:\n    provider: cloudflare\n    api_token: "+marker+"\n"+
		"  dns01_credentials:\n    - name: cf\n      provider: cloudflare\n      api_token: tok\n"+
		"  base_domains:\n    - name: stg\n      domain: stg.example.net\n      dns01:\n        credential: cf\n"+
		"  trusted_proxies: [\"198.51.100.0/24\"]\n"+
		"session:\n  idle_timeout: 45m\nserver:\n  version_check_enabled:\n  disk_gc_threshold: 80\n"+
		"security_logs:\n  pii:\n    drop_fields: [card]\n")
	doc, paths, skipped, err := DocumentFromFile([]byte(file))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"session.idle_timeout", "edge.acme_email", "edge.acme_ca", "edge.base_domain", "edge.base_domains", "server.disk_gc_threshold", "security_logs.pii.drop_fields"}; !slices.Equal(paths, want) {
		t.Errorf("paths = %v, want %v", paths, want)
	}
	if want := []string{"edge.dns01", "edge.trusted_proxies", "server.version_check_enabled"}; !slices.Equal(skipped, want) {
		t.Errorf("skipped = %v, want %v", skipped, want)
	}
	if strings.Contains(string(doc), marker) || strings.Contains(string(doc), "tok") {
		t.Errorf("the document holds a token:\n%s", doc)
	}
	got, err := ParseDocument(doc)
	if err != nil || !slices.Equal(got, paths) {
		t.Errorf("the adopted document: %v %v\n%s", got, err, doc)
	}
	// With the adopted keys gone from config.yaml, the effective config is what it was.
	before, err := Parse([]byte(file))
	if err != nil {
		t.Fatal(err)
	}
	trimmed := strings.Replace(file, "session:\n  idle_timeout: 45m\n", "", 1)
	trimmed = strings.Replace(trimmed, "  disk_gc_threshold: 80\n", "", 1)
	after, _ := mustEffective(t, trimmed, string(doc))
	if after.Session.IdleTimeout != before.Session.IdleTimeout || after.Server.DiskGCThreshold != 80 {
		t.Errorf("after adopt: idle %v gc %d", after.Session.IdleTimeout.D(), after.Server.DiskGCThreshold)
	}
	if _, _, _, err := DocumentFromFile([]byte(validYAML(t, "edgee: {}\n"))); err == nil {
		t.Error("an undecodable file was adopted")
	}
}

// No error of the settings code shows a value: a marker planted in the file and in the document
// never appears in any refusal, in any of its forms.
func TestNoValueInSettingsErrors(t *testing.T) {
	creds := "  dns01_credentials:\n    - name: cf\n      provider: cloudflare\n      api_token: " + marker + "tok\n"
	files := []string{
		validYAML(t, creds),
		strings.Replace(validYAML(t, creds), `"https://acme.example/directory"`, `"http://`+marker+`.example/d"`, 1),
		validYAML(t, "alerting:\n  dead_mans_url: \"ftp://"+marker+".example/x\"\n"),
		validYAML(t, "  client_ip_header: "+marker+"\n"),
		validYAML(t, "admin:\n  subdomain: admin\n  hostname: "+marker+".example.com\n"),
		validYAML(t, "  dns01_credentials:\n    - name: \""+marker+"\"\n      provider: \""+marker+"\"\n      api_token: \"\"\n"),
		validYAML(t, creds+"  base_domain: apps.example.com\n  dns01:\n    credential: \""+marker+"\"\n    api_token: \""+marker+"\"\n"),
		validYAML(t, "settings_lock: \""+marker+"\"\n"),
		noACME(t, ""),
	}
	docs := []string{
		"edge:\n  acme_ca: \"https://u:" + marker + "@acme.example/d\"\n  acme_email: " + marker + "\n",
		"edge:\n  base_domain: " + marker + ".example.com\n",
		"edge:\n  base_domain: " + strings.ToLower(marker) + ".example.com\n  dns01:\n    credential: zqxplantedcanary\n",
		"edge:\n  base_domains:\n    - name: \"" + marker + "\"\n      domain: \"" + marker + "\"\n      catch_all: true\n",
		"alerting:\n  dead_mans_url: \"gopher://" + marker + "\"\n",
		"backups:\n  helper_image: \"-" + marker + "\"\n",
		"security_logs:\n  feeds:\n    dshield_contact: \"" + marker + "\"\n  response:\n    mode: " + marker + "\n  blocking:\n    never_block: [\"" + marker + "\"]\n",
		"security_logs:\n  pii:\n    hash_fields: [\"" + marker + " x\"]\n  detection:\n    patterns:\n      exclude_apps: [\"" + marker + " x\"]\n",
		"server:\n  build_concurrency: " + marker + "\n  build_cache_keep: " + marker + "\n",
		"admin:\n  subdomain: " + marker + "\n",
		"encryption_key: " + marker + "\n",
		"edge:\n  dns01:\n    credential: cf\n    api_token: " + marker + "\n",
		"edge:\n  trusted_proxies: [" + marker + "]\n",
		"session:\n  idle_timeout: " + marker + "\n",
		"edge:\n  acme_email: [" + marker + "\n",
		"edge:\n  " + marker + ": x\n",
		marker + ":\n  x: 1\n",
		"edge:\n  acme_email: !" + marker + " x\n",
		"session:\n  idle_timeout: 77077h\n",
		"",
	}
	shows := func(text string) bool { return strings.Contains(strings.ToLower(text), strings.ToLower(marker)) }
	checked := 0
	for _, f := range files {
		for _, d := range docs {
			_, _, err := Effective([]byte(f), []byte(d), "config.yaml")
			if err == nil {
				continue
			}
			checked++
			text := refusalText(err)
			if dd, ok := diagnostics(err); ok {
				text += "\n" + dd.Terminal() + "\n" + string(dd.JSON())
			}
			if shows(text) {
				t.Errorf("a refusal shows a value:\nfile:\n%s\ndoc:\n%s\nerror:\n%s", f, d, text)
			}
			if strings.Contains(text, "77077") {
				t.Errorf("a refusal shows a number from the document:\n%s", text)
			}
		}
		if cfg, err := Parse([]byte(f)); err != nil {
			text := refusalText(err)
			if dd, ok := diagnostics(err); ok {
				text += "\n" + dd.Terminal()
			}
			if shows(text) {
				t.Errorf("a file-phase refusal shows a value:\n%s", text)
			}
		} else if w := strings.Join(cfg.LoadWarnings, "\n"); shows(w) {
			t.Errorf("a load warning shows a value:\n%s", w)
		}
	}
	for _, d := range docs {
		for _, path := range []string{"edge.acme_email", "edge.dns01", "session.idle_timeout", marker} {
			if _, err := DocumentSet([]byte(d), path, marker); err != nil && shows(err.Error()) {
				t.Errorf("DocumentSet shows a value: %v", err)
			}
		}
		if _, err := DocumentChanged([]byte(d), nil); err != nil && shows(err.Error()) {
			t.Errorf("DocumentChanged shows a value: %v", err)
		}
	}
	if checked < 100 {
		t.Errorf("only %d refusals checked", checked)
	}
}

// diagnostics is err's *yamldiag.Diagnostics.
func diagnostics(err error) (*yamldiag.Diagnostics, bool) {
	var d *yamldiag.Diagnostics
	return d, errors.As(err, &d)
}
