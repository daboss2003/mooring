package definition

import (
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/compose"
	"gopkg.in/yaml.v3"
)

// net_raw: true keeps NET_RAW for one service; every other service drops it. The key survives the
// canonical, is absent from it when false (a stored definition's bytes don't change), and the
// generated compose passes the compose validator.
func TestNetRawOptIn(t *testing.T) {
	src := docWith(`  compose:
    services:
      web: {image: nginx:1.27}
      tools: {image: nicolaka/netshoot:v0.13, net_raw: true}
`)
	d, err := ParseNamed([]byte(src), "mooring.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !d.Spec.Compose.Services["tools"].NetRaw || d.Spec.Compose.Services["web"].NetRaw {
		t.Fatalf("net_raw parsed wrong: %+v", d.Spec.Compose.Services)
	}
	out, err := ComposeBytes(d)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Services map[string]map[string]any `yaml:"services"`
	}
	if err := yaml.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	if got, ok := doc.Services["web"]["cap_drop"].([]any); !ok || len(got) != 1 || got[0] != "NET_RAW" {
		t.Errorf("web cap_drop = %v, want [NET_RAW]:\n%s", doc.Services["web"]["cap_drop"], out)
	}
	if v, ok := doc.Services["tools"]["cap_drop"]; ok {
		t.Errorf("tools (net_raw: true) cap_drop = %v, want none", v)
	}
	if err := Validate(d, "/var/lib/mooring-apps/shop", compose.Env{}, nil); err != nil {
		t.Errorf("the generated compose fails validation: %v", err)
	}

	canon, err := Canonical(d)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(canon), "net_raw: true"); n != 1 {
		t.Errorf("canonical has %d net_raw lines, want 1:\n%s", n, canon)
	}
	again, err := ParseStored(canon)
	if err != nil || !again.Spec.Compose.Services["tools"].NetRaw {
		t.Fatalf("net_raw lost in the canonical round trip: %v", err)
	}

	// A definition stored before the key existed reads as false and its canonical is unchanged.
	old := docWith("  compose:\n    services:\n      web: {image: nginx:1.27}\n")
	od, err := ParseStored([]byte(old))
	if err != nil || od.Spec.Compose.Services["web"].NetRaw {
		t.Fatalf("old definition: %v %+v", err, od)
	}
	if c, _ := Canonical(od); strings.Contains(string(c), "net_raw") {
		t.Errorf("canonical of a definition without net_raw mentions it:\n%s", c)
	}
	if _, err := ParseNamed([]byte(docWith("  compose:\n    services:\n      web: {image: nginx:1.27, net_raw: maybe}\n")), "mooring.yaml"); err == nil {
		t.Error("net_raw: maybe accepted")
	}
}
