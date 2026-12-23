package cfgstore

import (
	"context"
	"errors"
	"testing"
)

// Every binding SaveCertBinding refuses before it writes anything matches ErrInvalidCertBinding, with the reason
// alone as its text; a failure of the database itself does not.
func TestSaveCertBindingRefusalsAreTyped(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	for _, tc := range []struct {
		cb   CertBinding
		want string
	}{
		{CertBinding{BindingName: "web cert", Hostname: "www.example.com", SyncDirRel: "certs"}, "binding name must be a simple identifier"},
		{CertBinding{BindingName: "web_cert", Hostname: " . ", SyncDirRel: "certs"}, "hostname is required"},
		{CertBinding{BindingName: "web_cert", Hostname: "www.example.com", SyncDirRel: ""}, "sync dir: path is required"},
		{CertBinding{BindingName: "web_cert", Hostname: "www.example.com", SyncDirRel: "/etc/certs"}, "sync dir: path must be relative to the app directory"},
		{CertBinding{BindingName: "web_cert", Hostname: "www.example.com", SyncDirRel: "../certs"}, "sync dir: path escapes the app directory"},
	} {
		err := st.SaveCertBinding(ctx, "blog", tc.cb)
		if !errors.Is(err, ErrInvalidCertBinding) || err.Error() != tc.want {
			t.Errorf("%+v: got %v (typed %v), want %q matching ErrInvalidCertBinding", tc.cb, err, errors.Is(err, ErrInvalidCertBinding), tc.want)
		}
	}
	if cbs, err := st.CertBindings("blog"); err != nil || len(cbs) != 0 {
		t.Fatalf("nothing may be written: %+v, %v", cbs, err)
	}
	if _, err := st.db.ExecContext(ctx, `CREATE TRIGGER v038h_no_write BEFORE INSERT ON app_cert_bindings BEGIN SELECT RAISE(ABORT, 'refused for test'); END`); err != nil {
		t.Fatal(err)
	}
	err := st.SaveCertBinding(ctx, "blog", CertBinding{BindingName: "web_cert", Hostname: "www.example.com", SyncDirRel: "certs"})
	if err == nil || errors.Is(err, ErrInvalidCertBinding) {
		t.Fatalf("a database failure: got %v (typed %v), want an untyped error", err, errors.Is(err, ErrInvalidCertBinding))
	}
	st.db.Close()
	if err := st.SaveCertBinding(ctx, "blog", CertBinding{BindingName: "web_cert", Hostname: "www.example.com", SyncDirRel: "certs"}); err == nil || errors.Is(err, ErrInvalidCertBinding) {
		t.Fatalf("a closed database: got %v, want an untyped error", err)
	}
}
