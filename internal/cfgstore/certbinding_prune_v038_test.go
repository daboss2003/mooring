package cfgstore

import (
	"context"
	"reflect"
	"testing"
)

func bindingNames(t *testing.T, st *Store, project string) []string {
	t.Helper()
	cbs, err := st.CertBindings(project)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, cb := range cbs {
		out = append(out, cb.BindingName)
	}
	return out
}

// PruneCertBindings deletes only the project's rows the caller calls stale, and returns them.
func TestPruneCertBindings(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	for _, b := range []struct{ project, name, host string }{
		{"shop", "a", "a.example.com"},
		{"shop", "b", "b.example.com"},
		{"shop", "c", "c.example.com"},
		{"blog", "a", "a.example.com"},
	} {
		if err := st.SaveCertBinding(ctx, b.project, CertBinding{BindingName: b.name, Hostname: b.host, SyncDirRel: ".mooring/certs/web/" + b.host, Required: true}); err != nil {
			t.Fatal(err)
		}
	}
	var asked []string
	removed, err := st.PruneCertBindings(ctx, "shop", func(cb CertBinding) bool {
		asked = append(asked, cb.Project+"/"+cb.BindingName)
		return cb.BindingName != "b"
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"shop/a", "shop/b", "shop/c"}; !reflect.DeepEqual(asked, want) {
		t.Errorf("stale was asked about %v, want %v", asked, want)
	}
	if len(removed) != 2 || removed[0].BindingName != "a" || removed[0].Hostname != "a.example.com" || removed[1].BindingName != "c" {
		t.Errorf("removed = %+v, want a and c", removed)
	}
	if got := bindingNames(t, st, "shop"); !reflect.DeepEqual(got, []string{"b"}) {
		t.Errorf("shop keeps %v, want [b]", got)
	}
	if got := bindingNames(t, st, "blog"); !reflect.DeepEqual(got, []string{"a"}) {
		t.Errorf("another app's rows must stay: blog has %v", got)
	}

	removed, err = st.PruneCertBindings(ctx, "shop", func(CertBinding) bool { return false })
	if err != nil || len(removed) != 0 {
		t.Errorf("nothing stale: removed %v, err %v", removed, err)
	}
	if got := bindingNames(t, st, "shop"); !reflect.DeepEqual(got, []string{"b"}) {
		t.Errorf("shop keeps %v, want [b]", got)
	}
}
