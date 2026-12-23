package cfgstore

import (
	"context"
	"testing"
	"time"
)

// NormalHostname is lower case with one trailing dot taken off (and no surrounding space).
func TestNormalHostname(t *testing.T) {
	for in, want := range map[string]string{
		"www.example.com":       "www.example.com",
		"WWW.Example.com":       "www.example.com",
		"www.example.com.":      "www.example.com",
		" MQTT.example.com. ":   "mqtt.example.com",
		"www.example.com..":     "www.example.com.",
		"*.Example.com":         "*.example.com",
		"":                      "",
		".":                     "",
		"API.EXAMPLE.COM.\t":    "api.example.com",
		"x.example.com.\n":      "x.example.com",
		"Ünïcode.example.com.":  "ünïcode.example.com",
		"under_score.example.":  "under_score.example",
		"trailing-dot-only.com": "trailing-dot-only.com",
	} {
		if got := NormalHostname(in); got != want {
			t.Errorf("NormalHostname(%q) = %q, want %q", in, got, want)
		}
	}
}

// SaveCertBinding stores the hostname normalised, whatever case or trailing dot it was given.
func TestSaveCertBindingStoresNormalHostname(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	if err := st.SaveCertBinding(ctx, "blog", CertBinding{BindingName: "web_cert", Hostname: " WWW.Example.com. ", SyncDirRel: "certs", Required: true}); err != nil {
		t.Fatal(err)
	}
	cbs, err := st.CertBindings("blog")
	if err != nil || len(cbs) != 1 || cbs[0].Hostname != "www.example.com" {
		t.Fatalf("stored = %+v, %v; want hostname www.example.com", cbs, err)
	}
	if hosts := st.AllCertHosts(); len(hosts) != 1 || hosts[0].Hostname != "www.example.com" {
		t.Fatalf("AllCertHosts = %+v", hosts)
	}
	if err := st.SaveCertBinding(ctx, "blog", CertBinding{BindingName: "dot", Hostname: ".", SyncDirRel: "certs"}); err == nil {
		t.Fatal("a hostname that is only a dot must be refused like an empty one")
	}
}

// CertBindingOwner compares normalised on both sides: a row stored before the store normalised (with
// capitals or a trailing dot) still names its app for any spelling of the hostname.
func TestCertBindingOwnerMatchesUnnormalisedRows(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	for _, r := range []struct{ project, name, host string }{
		{"blog", "web_cert", "MQTT.Example.com."},
		{"zoo", "web_cert", "www.example.com."},
		{"cafe", "web_cert", "API.example.com"},
	} {
		if _, err := st.db.ExecContext(ctx,
			`INSERT INTO app_cert_bindings(project, binding_name, hostname, sync_dir_rel, required, tls_ca, updated_at) VALUES(?, ?, ?, 'certs', 1, '', ?)`,
			r.project, r.name, r.host, time.Now().Unix()); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct{ host, except, want string }{
		{"mqtt.example.com", "shop", "blog"},
		{"MQTT.example.com.", "shop", "blog"},
		{"www.example.com", "shop", "zoo"},
		{"WWW.EXAMPLE.COM", "shop", "zoo"},
		{"api.example.com.", "shop", "cafe"},
		{"mqtt.example.com", "blog", ""},   // its own row
		{"mqtt.example.com..", "shop", ""}, // one dot only
		{"other.example.com", "shop", ""},
	} {
		got, taken, err := st.CertBindingOwner(ctx, tc.host, tc.except)
		if err != nil || got != tc.want || taken != (tc.want != "") {
			t.Errorf("CertBindingOwner(%q, except %q) = %q, %v, %v; want %q", tc.host, tc.except, got, taken, err, tc.want)
		}
	}
}
