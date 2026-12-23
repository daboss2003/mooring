package cfgstore

import (
	"context"
	"reflect"
	"testing"
)

// CertBindingsUnder returns every other app's cert binding one label below apex, not only the first: the
// new-catch-all check exempts some of them (their app routes the name) and must still see the rest. Each
// carries its app, its hostname as NormalHostname and its CA, by app and binding name.
func TestCertBindingsUnderReturnsEvery(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	for _, r := range []struct{ project, name, host, ca string }{
		{"cafe", "web_b", "Y.example.com", "corp"},
		{"blog", "web_z", "mqtt.example.com.", ""},
		{"blog", "web_a", "api.example.com", ""},
		{"shop", "web_c", "x.example.com", ""},
		{"zoo", "web_d", "deep.sub.example.com", ""},
	} {
		if err := st.SaveCertBinding(ctx, r.project, CertBinding{BindingName: r.name, Hostname: r.host, SyncDirRel: "certs", CA: r.ca}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := st.CertBindingsUnder(ctx, "Example.com.", "shop")
	if err != nil {
		t.Fatal(err)
	}
	want := []CertHost{
		{Hostname: "api.example.com", Project: "blog"},
		{Hostname: "mqtt.example.com", Project: "blog"},
		{Hostname: "y.example.com", CA: "corp", Project: "cafe"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("CertBindingsUnder = %+v, want %+v", got, want)
	}
}
