package definition

import (
	"strings"
	"testing"
)

func scalingDoc(service, scaling string) string {
	return "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: shop}\nspec:\n  compose:\n    services:\n" +
		service +
		"  scaling:\n    - service: web\n" + scaling
}

// Autoscaling that can run more than one copy is refused for what `replicas` refuses, with the same
// words: a writable volume and a published host port in a new file (at its line), a stateful image at
// submit. A stored definition still reads, so an app scaled this way keeps running until its next
// deploy.
func TestScalingCopiesRefusedAtSubmitOnly(t *testing.T) {
	const writable = "      web:\n        image: nginx:1.27\n        volumes:\n          - {name: data, target: /data}\n"
	const published = "      web:\n        image: nginx:1.27\n        ports:\n          - {internal: 8080, publish: true}\n"
	for _, tc := range []struct {
		name, service, scaling, want string
		line                         string
	}{
		{"writable volume", writable, "      enabled: true\n      min: 1\n      max: 3\n",
			`service "web" scaling max 3: volume "/data" is writable — copies can't share it (mount it read_only or run one copy)`, "mooring.yaml:15:"},
		{"published port", published, "      enabled: true\n      min: 1\n      max: 3\n",
			`service "web" scaling max 3: port 8080 is published on the host — copies would collide (route it through the edge or run one copy)`, "mooring.yaml:15:"},
		{"min alone above one", writable, "      enabled: true\n      min: 2\n      max: 0\n",
			`service "web" scaling min 2: volume "/data" is writable`, "mooring.yaml:14:"},
	} {
		src := scalingDoc(tc.service, tc.scaling)
		_, err := ParseNamed([]byte(src), "mooring.yaml")
		if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), tc.line) {
			t.Errorf("%s: err = %v, want %q at %s", tc.name, err, tc.want, tc.line)
		}
		d, err := ParseStored([]byte(src))
		if err != nil {
			t.Errorf("%s: a stored definition must still read: %v", tc.name, err)
			continue
		}
		if err := ValidateForSubmit(d); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: ValidateForSubmit = %v, want %q", tc.name, err, tc.want)
		}
	}

	// The same wording as replicas.
	rep, err := ParseNamed([]byte("apiVersion: mooring/v1\nkind: App\nmetadata: {slug: shop}\nspec:\n  compose:\n    services:\n"+
		"      web:\n        image: nginx:1.27\n        replicas: 3\n        volumes:\n          - {name: data, target: /data}\n"), "mooring.yaml")
	if rep != nil || err == nil || !strings.Contains(err.Error(), `replicas 3: volume "/data" is writable — copies can't share it (mount it read_only or run one copy)`) {
		t.Errorf("replicas wording changed: %v", err)
	}

	// A stateful image is refused at submit (its list grows between versions), never at read.
	db := "      web:\n        image: postgres:16\n"
	src := scalingDoc(db, "      enabled: true\n      min: 2\n      max: 2\n")
	d, err := ParseNamed([]byte(src), "mooring.yaml")
	if err != nil {
		t.Fatalf("a stateful image must pass Parse (checked at submit): %v", err)
	}
	if err := ValidateForSubmit(d); err == nil || !strings.Contains(err.Error(), `service "web" scaling max 2: "postgres:16" is a stateful image (database, broker or store) — run one copy`) {
		t.Errorf("ValidateForSubmit = %v, want the stateful-image refusal", err)
	}
	if _, err := ParseStored([]byte(src)); err != nil {
		t.Errorf("a stored definition must still read: %v", err)
	}

	// Allowed: disabled, at most one copy, a read-only volume, an internal port, one stateful copy.
	for name, tc := range map[string][2]string{
		"disabled":         {writable, "      enabled: false\n      min: 1\n      max: 3\n"},
		"max one":          {writable, "      enabled: true\n      min: 1\n      max: 1\n"},
		"unset min/max":    {writable, "      enabled: true\n"},
		"read-only volume": {"      web:\n        image: nginx:1.27\n        volumes:\n          - {name: assets, target: /assets, read_only: true}\n", "      enabled: true\n      min: 1\n      max: 3\n"},
		"internal port":    {"      web:\n        image: nginx:1.27\n        ports:\n          - {internal: 8080}\n", "      enabled: true\n      min: 1\n      max: 3\n"},
		"stateful max one": {db, "      enabled: true\n      min: 1\n      max: 1\n"},
	} {
		d, err := ParseNamed([]byte(scalingDoc(tc[0], tc[1])), "mooring.yaml")
		if err != nil {
			t.Errorf("%s: refused: %v", name, err)
			continue
		}
		if err := ValidateForSubmit(d); err != nil {
			t.Errorf("%s: refused at submit: %v", name, err)
		}
	}
}

// CheckScalingCopies runs all three checks for one entry (the dashboard's scaling form).
func TestCheckScalingCopies(t *testing.T) {
	spec := &Spec{Compose: Compose{Services: map[string]Service{
		"vol":   {Image: "nginx:1.27", Volumes: []Volume{{Name: "data", Target: "/data"}}},
		"port":  {Image: "nginx:1.27", Ports: []Port{{Internal: 8080, Publish: true}}},
		"db":    {Image: "redis:7"},
		"ok":    {Image: "nginx:1.27", Volumes: []Volume{{Name: "assets", Target: "/assets", ReadOnly: true}}, Ports: []Port{{Internal: 8080}}},
		"built": {Build: &Build{Language: "node"}},
	}}}
	for _, tc := range []struct {
		entry Scaling
		want  string
	}{
		{Scaling{Service: "vol", Enabled: true, Min: 1, Max: 4}, `service "vol" scaling max 4: volume "/data" is writable — copies can't share it (mount it read_only or run one copy)`},
		{Scaling{Service: "port", Enabled: true, Min: 1, Max: 2}, `service "port" scaling max 2: port 8080 is published on the host — copies would collide (route it through the edge or run one copy)`},
		{Scaling{Service: "db", Enabled: true, Min: 1, Max: 2}, `service "db" scaling max 2: "redis:7" is a stateful image (database, broker or store) — run one copy`},
		{Scaling{Service: "vol", Enabled: true, Min: 3}, `service "vol" scaling min 3: volume "/data" is writable`},
	} {
		if err := CheckScalingCopies(spec, tc.entry); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: err = %v, want %q", tc.entry, err, tc.want)
		}
	}
	for _, entry := range []Scaling{
		{Service: "vol", Enabled: false, Min: 1, Max: 4},
		{Service: "vol", Enabled: true, Min: 1, Max: 1},
		{Service: "db", Enabled: true, Min: 0, Max: 1},
		{Service: "ok", Enabled: true, Min: 1, Max: 5},
		{Service: "built", Enabled: true, Min: 1, Max: 5},
		{Service: "missing", Enabled: true, Min: 1, Max: 5},
	} {
		if err := CheckScalingCopies(spec, entry); err != nil {
			t.Errorf("%+v: refused: %v", entry, err)
		}
	}
	if err := CheckScalingCopies(nil, Scaling{Service: "vol", Enabled: true, Max: 3}); err != nil {
		t.Errorf("nil spec: %v", err)
	}
}
