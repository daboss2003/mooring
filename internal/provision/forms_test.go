package provision

import (
	"reflect"
	"sort"
	"strings"
	"testing"
)

// The generator never writes what the compose validator refuses: a one-letter volume name (docker
// compose reads `v:/x` as a Windows drive) or a string that is not UTF-8 (yaml.v3 writes it with
// an explicit !!binary tag).
func TestGeneratorRefusesFormsTheValidatorRefuses(t *testing.T) {
	base := func() Spec {
		return Spec{Slug: "shop", Services: []Service{{Name: "web", Image: "nginx:1.27"}}}
	}
	cases := map[string]func(*Spec){
		"one-letter volume": func(s *Spec) { s.Services[0].Volumes = []Volume{{Name: "v", Target: "/x"}} },
		"env not utf-8":     func(s *Spec) { s.Services[0].Env = []EnvVar{{Key: "K", Value: "a\xffb"}} },
		"command not utf-8": func(s *Spec) { s.Services[0].Command = []string{"run", "\xc3"} },
		"test not utf-8":    func(s *Spec) { s.Services[0].Healthcheck = &Healthcheck{Test: []string{"\xfe"}} },
		"target not utf-8":  func(s *Spec) { s.Services[0].Volumes = []Volume{{Source: "data", Target: "/x\xff"}} },
		"source not utf-8":  func(s *Spec) { s.Services[0].Volumes = []Volume{{Source: "d\xffta", Target: "/x"}} },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			s := base()
			mut(&s)
			if out, err := Generate(s); err == nil {
				t.Errorf("generated:\n%s", out)
			}
		})
	}
	ok := base()
	ok.Services[0].Volumes = []Volume{{Name: "vv", Target: "/x"}, {Name: "0a", Target: "/y"}}
	ok.Services[0].Env = []EnvVar{{Key: "K", Value: "héllo ✓"}}
	out, err := Generate(ok)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "!!") {
		t.Errorf("a tag in the generated compose:\n%s", out)
	}
}

// The service keys the generator can write. internal/compose allows exactly these (and its golden
// test pins a fixture that sets each one): a field added here must be added to its allowlist.
func TestGeneratedServiceKeys(t *testing.T) {
	var got []string
	ty := reflect.TypeOf(composeService{})
	for i := 0; i < ty.NumField(); i++ {
		got = append(got, strings.Split(ty.Field(i).Tag.Get("yaml"), ",")[0])
	}
	sort.Strings(got)
	want := []string{"build", "cap_drop", "command", "cpus", "depends_on", "environment", "healthcheck", "image", "mem_limit",
		"mem_reservation", "ports", "profiles", "restart", "scale", "shm_size", "stop_grace_period", "ulimits", "volumes"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("composeService keys = %v\nupdate internal/compose allowedServiceKeys and this list together", got)
	}
}
