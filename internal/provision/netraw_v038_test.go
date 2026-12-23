package provision

import (
	"testing"

	"gopkg.in/yaml.v3"
)

// Every generated service drops NET_RAW unless it asks to keep it.
func TestGeneratedServicesDropNetRaw(t *testing.T) {
	out, err := Generate(Spec{Slug: "shop", Services: []Service{
		{Name: "web", Image: "nginx:1.27"},
		{Name: "tools", Image: "nicolaka/netshoot:v0.13", NetRaw: true},
		{Name: "api", Build: &Build{Context: ".", Dockerfile: ".mooring/Dockerfile.api"}},
		{Name: "job", Image: "alpine:3.20", Scheduled: true},
	}})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Services map[string]map[string]any `yaml:"services"`
	}
	if err := yaml.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"web", "api", "job"} {
		got, ok := doc.Services[name]["cap_drop"].([]any)
		if !ok || len(got) != 1 || got[0] != "NET_RAW" {
			t.Errorf("service %s cap_drop = %v, want [NET_RAW]:\n%s", name, doc.Services[name]["cap_drop"], out)
		}
	}
	if v, ok := doc.Services["tools"]["cap_drop"]; ok {
		t.Errorf("service tools sets net_raw but got cap_drop %v", v)
	}
}
