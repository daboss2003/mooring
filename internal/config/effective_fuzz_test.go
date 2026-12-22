package config

import (
	"bytes"
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/daboss2003/mooring/internal/yamldiag"
)

// FuzzEffective: ParseDocument and Effective never panic; a document's paths are Movable and
// survive a DocumentGet → DocumentSet round trip unchanged, DocumentUnset changes exactly the key it
// removes, and DocumentExport holds exactly the keys config.yaml doesn't override; whatever Effective
// accepts passes Problems again and config.yaml alone (the file phase) accepts it too; a document
// never changes a value config.yaml writes, however the key is written (an alias, a merge, a tag);
// and adopting config.yaml's values (DocumentFromFile) changes nothing in force.
func FuzzEffective(f *testing.F) {
	hash, err := validHash()
	if err != nil {
		f.Fatal(err)
	}
	base := "bind_addr: \"127.0.0.1:9000\"\n" +
		"encryption_key: \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"\n" +
		"ip_allowlist: [\"203.0.113.10/32\"]\n" +
		"auth:\n  username: operator\n  password_hash: \"" + hash + "\"\n" +
		"edge:\n  mode: managed\n"
	acme := "  acme_email: ops@example.com\n  acme_ca: https://acme.example/directory\n"
	creds := "  dns01_credentials:\n    - name: cf\n      provider: cloudflare\n      api_token: tok\n"
	files := []string{
		base + acme,
		base,
		base + acme + "  base_domain: example.com\n" + creds,
		base + acme + "  trusted_proxies: [cloudflare]\n  apply_probe_window: 10s\nsession:\n  idle_timeout: 2h\n",
		base + acme + "admin:\n  subdomain: admin\n",
		// Keys only the decoder's reading shows config.yaml writes.
		base + acme + "monitor:\n  &k poll_interval: 30s\ngit:\n  *k : 1m\n",
		base + "  !!binary YWNtZV9lbWFpbA==: file@example.com\n  acme_ca: https://acme.example/directory\n",
		base + acme + "monitor: &m\n  poll_interval: 30s\ngit:\n  <<: *m\n",
		base + acme + "session:\n  !!str idle_timeout: 20m\n  ? absolute_timeout\n  : 6h\n",
		base + acme + "server: {<<: {version_check_interval: 2h}}\n",
		// Values that break a rule new in v0.37.0: corrected or kept, with a load warning.
		base + acme + "session:\n  idle_timeout: 30s\nmonitor:\n  metrics_retention: -1h\n  poll_interval: 11m\n",
		base + "  acme_email: ops@example.com\n  acme_ca: http://acme.example/d\n",
	}
	docs := []string{
		"",
		"session:\n  idle_timeout: 30m\n  absolute_timeout: 3d\n",
		"edge:\n  trusted_proxies: [cloudflare]\n",
		"edge:\n  trusted_proxies: []\n",
		"edge:\n  acme_email: a@example.com\n  acme_ca: https://ca.example/dir\n",
		"edge:\n  base_domain: example.com\n  dns01:\n    credential: cf\n",
		"edge:\n  base_domains:\n    - name: shop\n      domain: shop.example\n      dns01: {credential: cf}\n",
		"alerting:\n  dead_mans_url: https://hc.example/ping\n",
		"edge:\n  apply_probe_window: 31m\n",
		"edge:\n  mode: unmanaged\n",
		"a: &x 1\nb: *x\n",
		"session: !!map {idle_timeout: 5m}\n",
		"session:\n  idle_timeout: 5m\n---\nx: 1\n",
		"git:\n  poll_interval: 5m\n",
		"edge:\n  acme_email: dash@example.com\n",
		"monitor:\n  poll_interval: 20s\n  metrics_retention: 2d\n",
		"session:\n  idle_timeout: 1s\n",
		"server:\n  version_check_interval: 3h\n",
		"edge:\n  acme_ca: http://acme.example/d\n",
		"alerting:\n  quiet_start_hour: 22\n  quiet_end_hour: 99\n",
	}
	for _, file := range files {
		for _, doc := range docs {
			f.Add(file, doc)
		}
	}
	f.Fuzz(func(t *testing.T, file, doc string) {
		fileRaw, docRaw := []byte(file), []byte(doc)
		paths, perr := ParseDocument(docRaw)
		if perr != nil && !errors.Is(perr, ErrDocument) {
			t.Fatalf("ParseDocument error does not wrap ErrDocument: %v", perr)
		}
		if perr == nil {
			roundTrip(t, docRaw, paths)
			unsetRoundTrip(t, docRaw, paths)
			exportRoundTrip(t, docRaw, fileRaw, paths)
		}
		adoptRoundTrip(t, fileRaw)

		cfg, src, err := Effective(fileRaw, docRaw, "config.yaml")
		if perr != nil {
			if err == nil || !errors.Is(err, ErrDocument) {
				t.Fatalf("ParseDocument refused the document, Effective said %v", err)
			}
			return
		}
		if err != nil {
			if errors.Is(err, ErrDocument) {
				t.Fatalf("Effective refused a document ParseDocument accepts: %v", err)
			}
			return
		}
		if ps := cfg.Problems(); len(ps) > 0 {
			t.Fatalf("Effective accepted a config with problems: %v", ps)
		}
		if _, perr := Parse(fileRaw); perr != nil {
			t.Fatalf("Effective accepted, but config.yaml alone is refused: %v", refusalText(perr))
		}

		// config.yaml's own values: decoded without defaults (what it writes), and with them (what
		// they are once the defaults apply).
		written := &Config{}
		if err := yamlStrict(fileRaw, written); err != nil {
			t.Fatalf("Effective accepted a file that does not decode: %v", err)
		}
		own := &Config{}
		_ = yamlStrict(fileRaw, own)
		applyDefaults(own)
		own.resolveDNS01Credentials()
		check := func(path string) {
			w, ok := fieldByPath(reflect.ValueOf(written), path)
			if !ok || w.IsZero() {
				return // not written (or written as the zero value, which a default may fill)
			}
			got, _ := fieldByPath(reflect.ValueOf(cfg), path)
			want, _ := fieldByPath(reflect.ValueOf(own), path)
			if !reflect.DeepEqual(got.Interface(), want.Interface()) {
				t.Fatalf("%s: the document changed a value config.yaml sets", path)
			}
		}
		// Intentional: every key, whatever its Source says — a key config.yaml writes in a way the
		// index misreads would be reported as not set, and its check skipped with it.
		for _, k := range Movable {
			if _, ok := src[k.Path]; !ok {
				t.Fatalf("%s: no source", k.Path)
			}
			check(k.Path)
		}
		for _, p := range FileOnly {
			check(p)
		}
	})
}

// unsetRoundTrip checks that removing each key of a document changes that key and no other.
func unsetRoundTrip(t *testing.T, doc []byte, paths []string) {
	t.Helper()
	for _, p := range paths {
		u, err := DocumentUnset(doc, p)
		if err != nil {
			t.Fatalf("DocumentUnset(%s): %v", p, err)
		}
		if changed, err := DocumentChanged(doc, u); err != nil || !slices.Equal(changed, []string{p}) {
			t.Fatalf("DocumentUnset(%s) changed %v (%v)", p, changed, err)
		}
	}
}

// exportRoundTrip checks that what DocumentExport leaves uncommented is a settings document with
// exactly the keys config.yaml doesn't write, each with the document's value.
func exportRoundTrip(t *testing.T, doc, fileRaw []byte, paths []string) {
	t.Helper()
	out, err := DocumentExport(doc, fileRaw)
	if err != nil {
		t.Fatalf("DocumentExport of a document ParseDocument accepts: %v", err)
	}
	got, err := ParseDocument(out)
	if err != nil {
		t.Fatalf("the export is not a settings document: %v\n%s", err, out)
	}
	fileSets := fileSetsOf(fileRaw)
	var want []string
	for _, p := range paths {
		if fileSets == nil || !fileSets(p) {
			want = append(want, p)
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("the export holds %v, want %v\n%s", got, want, out)
	}
	for _, p := range want {
		a, _, aerr := DocumentGet(doc, p)
		b, _, berr := DocumentGet(out, p)
		if aerr != nil || berr != nil || a != b {
			t.Fatalf("the export changed %s", p)
		}
	}
}

// adoptRoundTrip checks that a document adopted from config.yaml (DocumentFromFile) holds keys
// config.yaml writes, and changes nothing in force: Effective with it is Effective without it.
func adoptRoundTrip(t *testing.T, fileRaw []byte) {
	t.Helper()
	before, _, err := Effective(fileRaw, nil, "config.yaml")
	if err != nil || len(fileRaw) > yamldiag.MaxInput {
		return
	}
	doc, paths, _, err := DocumentFromFile(fileRaw)
	if err != nil {
		t.Fatalf("DocumentFromFile of an accepted config.yaml: %v", err)
	}
	got, err := ParseDocument(doc)
	if err != nil || !slices.Equal(got, paths) {
		t.Fatalf("the adopted document holds %v (%v), DocumentFromFile says %v", got, err, paths)
	}
	fileSets := fileSetsOf(fileRaw)
	for _, p := range paths {
		if !fileSets(p) {
			t.Fatalf("adopted %s, which config.yaml doesn't write", p)
		}
	}
	after, src, err := Effective(fileRaw, doc, "config.yaml")
	if err != nil {
		t.Fatalf("Effective refuses config.yaml with its own adopted values: %v", refusalText(err))
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatal("adopting config.yaml's values changed the effective config")
	}
	for _, p := range paths {
		if !src[p].Overridden {
			t.Fatalf("%s: adopted but not overridden by config.yaml: %+v", p, src[p])
		}
	}
}

// roundTrip checks that a document is rebuilt, byte for byte canonical and value for value equal,
// from what DocumentGet reads out of it.
func roundTrip(t *testing.T, doc []byte, paths []string) {
	t.Helper()
	var canon []byte
	for _, p := range paths {
		if _, ok := MovableByPath(p); !ok {
			t.Fatalf("ParseDocument returned %q, which is not a Movable path", p)
		}
		v, ok, err := DocumentGet(doc, p)
		if err != nil || !ok {
			t.Fatalf("DocumentGet(%s) = %v, %v on a document that sets it", p, ok, err)
		}
		if canon, err = DocumentSet(canon, p, v); err != nil {
			t.Fatalf("DocumentSet(%s) refused the value DocumentGet returned: %v", p, err)
		}
	}
	if changed, err := DocumentChanged(doc, canon); err != nil || len(changed) > 0 {
		t.Fatalf("rebuilt document differs at %v (%v)", changed, err)
	}
	again := []byte{}
	for _, p := range paths {
		v, _, err := DocumentGet(canon, p)
		if err != nil {
			t.Fatal(err)
		}
		if again, err = DocumentSet(again, p, v); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(again, canon) {
		t.Fatalf("canonical form is not stable:\n%s\n---\n%s", canon, again)
	}
}
