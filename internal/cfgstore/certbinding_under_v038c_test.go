package cfgstore

import (
	"context"
	"testing"
)

// CertBindingsUnder finds another app's cert binding on a hostname exactly one label below apex (what a
// catch-all `*.apex` serves), in any case and with a trailing dot ignored, and nothing deeper or at the apex.
func TestCertBindingUnder(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	for _, r := range []struct{ project, name, host string }{
		{"blog", "web_a", "Deep.Sub.example.com"},
		{"blog", "web_b", "example.com"},
		{"shop", "web_c", "MQTT.Example.com."},
		{"zoo", "web_d", "api.example.org"},
	} {
		if err := st.SaveCertBinding(ctx, r.project, CertBinding{BindingName: r.name, Hostname: r.host, SyncDirRel: "certs"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		apex, except, wantProject, wantHost string
	}{
		{"example.com", "", "shop", "mqtt.example.com"},
		{"EXAMPLE.com.", "blog", "shop", "mqtt.example.com"},
		{"example.com", "shop", "", ""},
		{"sub.example.com", "", "blog", "deep.sub.example.com"},
		{"example.org", "", "zoo", "api.example.org"},
		{"example.net", "", "", ""},
		{"", "", "", ""},
	} {
		got, err := st.CertBindingsUnder(ctx, c.apex, c.except)
		if err != nil {
			t.Fatalf("CertBindingsUnder(%q, %q): %v", c.apex, c.except, err)
		}
		p, h, wantN := "", "", 0
		if len(got) > 0 {
			p, h = got[0].Project, got[0].Hostname
		}
		if c.wantProject != "" {
			wantN = 1
		}
		if len(got) != wantN || p != c.wantProject || h != c.wantHost {
			t.Errorf("CertBindingsUnder(%q, %q) = %+v; want %q, %q", c.apex, c.except, got, c.wantProject, c.wantHost)
		}
	}
}
