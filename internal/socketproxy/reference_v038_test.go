package socketproxy

import (
	"os"
	"reflect"
	"testing"

	"gopkg.in/yaml.v3"
)

// The reference file for an operator-run proxy (docker.external_proxy, shipped as
// /usr/share/mooring/socket-proxy/docker-compose.yml) runs the same service as the proxy Mooring
// manages: same image, same hardening, same verbs. A difference crept in once (read_only, which
// crash-loops this image).
func TestReferenceComposeMatchesEmbedded(t *testing.T) {
	ref, err := os.ReadFile("../../deploy/socket-proxy/docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	services := func(name string, b []byte) map[string]any {
		t.Helper()
		var doc map[string]any
		if err := yaml.Unmarshal(b, &doc); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		s, ok := doc["services"].(map[string]any)
		if !ok || len(s) == 0 {
			t.Fatalf("%s: no services", name)
		}
		return s
	}
	embedded, reference := services("embedded", Compose()), services("reference", ref)
	if !reflect.DeepEqual(embedded, reference) {
		t.Errorf("the reference proxy differs from the embedded one:\nembedded:  %v\nreference: %v", embedded, reference)
	}
}

// The proxy answers only the three read verbs Mooring uses (/containers, /info, /version): the image's
// own defaults also serve /events and /_ping, which Mooring never reads.
func TestProxyDeniesEventsAndPing(t *testing.T) {
	var doc struct {
		Services map[string]struct {
			Environment map[string]string `yaml:"environment"`
			Healthcheck any               `yaml:"healthcheck"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(Compose(), &doc); err != nil {
		t.Fatal(err)
	}
	svc, ok := doc.Services["docker-socket-proxy"]
	if !ok {
		t.Fatal("no docker-socket-proxy service")
	}
	for _, k := range []string{"EVENTS", "PING"} {
		if v, ok := svc.Environment[k]; !ok || v != "0" {
			t.Errorf("%s = %q (set %v); want \"0\"", k, v, ok)
		}
	}
	// Nothing in the file probes /_ping (the image has no HEALTHCHECK either).
	if svc.Healthcheck != nil {
		t.Errorf("healthcheck %v: check it doesn't use /_ping before keeping PING: \"0\"", svc.Healthcheck)
	}
}
