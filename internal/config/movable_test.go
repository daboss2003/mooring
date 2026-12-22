package config

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

// yamlLeaves lists every key path of t (dot-separated, no list indexes): a struct (or a pointer to
// one) is descended into unless covered(path) says its whole value is accounted for; anything else
// (a scalar, a list) is a leaf.
func yamlLeaves(t reflect.Type, prefix string, covered func(string) bool, out *[]string) {
	for i := 0; i < t.NumField(); i++ {
		key := yamlKey(t.Field(i))
		if key == "" {
			continue
		}
		path := prefix + key
		ft := t.Field(i).Type
		for ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		if ft.Kind() == reflect.Struct && !covered(path) {
			yamlLeaves(ft, path+".", covered, out)
			continue
		}
		*out = append(*out, path)
	}
}

// underPath reports whether path is prefix or lies under it, segment by segment.
func underPath(path, prefix string) bool {
	return path == prefix || strings.HasPrefix(path, prefix+".")
}

// Every key of config.yaml is either a dashboard setting (Movable) or file-only, never both and
// never neither; the table names only keys that exist, each once.
func TestMovableAndFileOnlyCoverEveryKey(t *testing.T) {
	cfgT := reflect.TypeOf(Config{})
	movable := map[string]bool{}
	for _, k := range Movable {
		if movable[k.Path] {
			t.Errorf("Movable lists %s twice", k.Path)
		}
		movable[k.Path] = true
		if _, ok := typeByPath(cfgT, k.Path); !ok {
			t.Errorf("Movable path %s is not a key of Config", k.Path)
		}
		if !slices.Contains(Sections, k.Section) {
			t.Errorf("Movable path %s: section %q is not in Sections", k.Path, k.Section)
		}
		for _, f := range FileOnly {
			if underPath(k.Path, f) || underPath(f, k.Path) {
				t.Errorf("%s is both Movable and under file-only %s", k.Path, f)
			}
		}
		for other := range movable {
			if other != k.Path && (underPath(k.Path, other) || underPath(other, k.Path)) {
				t.Errorf("Movable paths %s and %s overlap", k.Path, other)
			}
		}
	}
	seen := map[string]bool{}
	for _, f := range FileOnly {
		if seen[f] {
			t.Errorf("FileOnly lists %s twice", f)
		}
		seen[f] = true
		if _, ok := typeByPath(cfgT, f); !ok {
			t.Errorf("FileOnly entry %s is not a key of Config", f)
		}
	}
	coveredBy := func(path string) (bool, bool) {
		var mv, fo bool
		for p := range movable {
			mv = mv || underPath(path, p)
		}
		for _, f := range FileOnly {
			fo = fo || underPath(path, f)
		}
		return mv, fo
	}
	var leaves []string
	yamlLeaves(cfgT, "", func(p string) bool { mv, fo := coveredBy(p); return mv || fo }, &leaves)
	if len(leaves) < 100 {
		t.Fatalf("only %d keys found: the walk is broken", len(leaves))
	}
	for _, l := range leaves {
		switch mv, fo := coveredBy(l); {
		case mv && fo:
			t.Errorf("%s is both Movable and file-only", l)
		case !mv && !fo:
			t.Errorf("%s is neither Movable nor file-only: add it to one of them in movable.go", l)
		}
	}
	// Every Movable path is reached by the walk (a whole object is a leaf there, not descended into).
	for p := range movable {
		if !slices.Contains(leaves, p) {
			t.Errorf("Movable path %s is not a whole key of Config (the walk never stops on it)", p)
		}
	}
}

// movableOf maps a problem's path (with list indexes) to the Movable path it is at or under.
func TestMovableOf(t *testing.T) {
	for in, want := range map[string]string{
		"edge.acme_email":                       "edge.acme_email",
		"edge.base_domains[1].domain":           "edge.base_domains",
		"edge.base_domains":                     "edge.base_domains",
		"edge.dns01.credential":                 "edge.dns01",
		"security_logs.pii.drop_fields[3]":      "security_logs.pii.drop_fields",
		"server.start_gate.settle_grace":        "server.start_gate.settle_grace",
		"edge.dns01_credentials[0].api_token":   "",
		"trusted_proxies[0]":                    "",
		"edge.trusted_proxies[0]":               "edge.trusted_proxies",
		"security_logs.archive.s3.bucket":       "",
		"security_logs.archive.retention":       "security_logs.archive.retention",
		"security_logs.host_logs.journal":       "security_logs.host_logs.journal",
		"security_logs.host_logs.auth_log":      "",
		"server.service_log_max_retain":         "server.service_log_max_retain",
		"server.service_log_max_retainx":        "",
		"edge.base_domainsx":                    "",
		"edge":                                  "",
		"edge.acme_email.x":                     "edge.acme_email",
		"alerting.dead_mans_url":                "alerting.dead_mans_url",
		"server.start_gate":                     "",
		"server.start_gate.enabled":             "server.start_gate.enabled",
		"security_logs.blocking.never_block[0]": "security_logs.blocking.never_block",
	} {
		got, ok := movableOf(in)
		if got != want || ok != (want != "") {
			t.Errorf("movableOf(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
}
