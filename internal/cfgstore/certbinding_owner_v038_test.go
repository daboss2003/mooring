package cfgstore

import (
	"context"
	"testing"
)

// CertBindingOwner names another app with a cert binding for the hostname, whatever its case, and
// never the app asking.
func TestCertBindingOwner(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	for _, b := range []struct{ project, name, host string }{
		{"shop", "emqx-mqtt", "mqtt.example.com"},
		{"blog", "web-www", "WWW.example.com"},
		{"zoo", "web-www", "www.example.com"},
	} {
		if err := st.SaveCertBinding(ctx, b.project, CertBinding{BindingName: b.name, Hostname: b.host, SyncDirRel: ".mooring/certs/x", Required: true}); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		host, except, want string
		taken              bool
	}{
		{"mqtt.example.com", "shop", "", false},     // its own binding
		{"MQTT.example.com", "blog", "shop", true},  // another app's, any case
		{" www.example.com ", "shop", "blog", true}, // the first by name when several apps bind it
		{"www.example.com", "blog", "zoo", true},
		{"api.example.com", "shop", "", false},
	} {
		got, taken, err := st.CertBindingOwner(ctx, tc.host, tc.except)
		if err != nil || got != tc.want || taken != tc.taken {
			t.Errorf("CertBindingOwner(%q, except %q) = %q, %v, %v; want %q, %v", tc.host, tc.except, got, taken, err, tc.want, tc.taken)
		}
	}
}

// AllCertHosts carries the app that declared each hostname.
func TestAllCertHostsProject(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	if err := st.SaveCertBinding(ctx, "shop", CertBinding{BindingName: "emqx-mqtt", Hostname: "mqtt.example.com", SyncDirRel: ".mooring/certs/x", CA: "corp"}); err != nil {
		t.Fatal(err)
	}
	hosts := st.AllCertHosts()
	if len(hosts) != 1 || hosts[0] != (CertHost{Hostname: "mqtt.example.com", CA: "corp", Project: "shop"}) {
		t.Fatalf("AllCertHosts = %+v", hosts)
	}
}
