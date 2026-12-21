package provision

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// A one-letter volume name is refused with the reason, in the definition layer's words.
func TestOneLetterVolumeNameSaysWhy(t *testing.T) {
	spec := Spec{Slug: "shop", Services: []Service{{Name: "web", Image: "nginx:1.27", Volumes: []Volume{{Name: "v", Target: "/x"}}}}}
	err := spec.Validate()
	const want = `service "web": volume name "v" must be at least two characters: docker compose reads a one-letter name before ':' as a Windows drive letter`
	if err == nil || err.Error() != want {
		t.Errorf("got %v, want %q", err, want)
	}
	for _, bad := range []string{"V", "-a", "a b", strings.Repeat("a", 64)} {
		spec.Services[0].Volumes[0].Name = bad
		if err := spec.Validate(); err == nil || !strings.Contains(err.Error(), "is invalid") {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

// A list item that is exactly `<<` is written quoted. docker compose reads a plain `<<` in a list as
// a YAML merge key and drops it (checked with `docker compose config`, compose v5.6.0: the command
// [sh, <<, -c] ran as [sh, -c]); a quoted one is kept.
func TestMergeKeyLookalikeArgumentIsQuoted(t *testing.T) {
	cmd := []string{"sh", "<<", "-c", "cat <<EOF", "<<x", "<< "}
	test := []string{"<<", "x"}
	spec := Spec{Slug: "shop", Services: []Service{{
		Name: "web", Image: "nginx:1.27", Command: cmd, Healthcheck: &Healthcheck{Test: test},
		Env: []EnvVar{{Key: "A", Value: "<<"}},
	}}}
	out, err := Generate(spec)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.TrimSpace(line) == "- <<" {
			t.Errorf("a plain << list item:\n%s", out)
		}
	}
	if n := strings.Count(string(out), `- "<<"`); n != 2 {
		t.Errorf("want 2 quoted << items, got %d:\n%s", n, out)
	}
	// Everything else is written as before.
	for _, want := range []string{"- cat <<EOF\n", "- <<x\n", "- '<< '\n", "- A=<<\n"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("want %q in\n%s", want, out)
		}
	}
	var back struct {
		Services map[string]struct {
			Command     []string `yaml:"command"`
			Healthcheck struct {
				Test []string `yaml:"test"`
			} `yaml:"healthcheck"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(out, &back); err != nil {
		t.Fatal(err)
	}
	if got := back.Services["web"].Command; strings.Join(got, "\x00") != strings.Join(cmd, "\x00") {
		t.Errorf("command reads back as %q", got)
	}
	if got := back.Services["web"].Healthcheck.Test; strings.Join(got, "\x00") != "CMD\x00<<\x00x" {
		t.Errorf("healthcheck test reads back as %q", got)
	}
}

// awkwardText are strings YAML or docker compose could read as something other than the text: merge
// keys, nulls, YAML 1.1 booleans, numbers, tags, anchors, aliases, flow and block indicators,
// comments, document markers, quotes and unusual spaces. `$` is left out: command arguments keep
// compose's variables on purpose, and env literals have their own round-trip test.
var awkwardText = []string{
	"<<", "<<x", "<< ", " <<", "<", "=", "~", "null", "Null", "yes", "Yes", "on", "off", "y", "n", "Y", "N",
	"0o17", "017", "0x1f", "1e3", "1_000", "1:20", ".inf", ".nan", "true", "2001-12-14", "-", "?", "!",
	"!reset", "!override", "!!str", "*a", "&a", "%x", "@x", "`x", "|", ">", "#x", "x #y", "- x", ": x",
	"a: b", "{a}", "[a]", ",", "a,b", "'", "\"", "\\", "\t", "x\ty", "...", "---", "--- x", "... x",
	string(rune(0xa0)), string(rune(0x85)), string(rune(0x2028)), string(rune(0xfeff)), "\r", "x\ry",
}

// The real compose reads every command and healthcheck argument and every env literal back as
// written. Skipped when docker isn't installed; `config` needs no daemon.
func TestGeneratedArgumentsRoundTripThroughDockerCompose(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not installed")
	}
	if err := exec.Command("docker", "compose", "version").Run(); err != nil {
		t.Skip("docker compose not available")
	}
	var env []EnvVar
	for i, s := range awkwardText {
		env = append(env, EnvVar{Key: "K" + string(rune('A'+i/26)) + string(rune('A'+i%26)), Value: s})
	}
	spec := Spec{Slug: "shop", Services: []Service{{
		Name: "web", Image: "nginx:1.27", Command: awkwardText, Healthcheck: &Healthcheck{Test: awkwardText}, Env: env,
	}}}
	out, err := Generate(spec)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cf := filepath.Join(dir, "docker-compose.yml")
	if err := os.WriteFile(cf, out, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("docker", "compose", "-p", "mooring-argprobe", "--project-directory", dir, "-f", cf, "config", "--format", "json")
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME")}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	raw, err := cmd.Output()
	if err != nil {
		t.Fatalf("docker compose config: %v\n%s", err, stderr.String())
	}
	var doc struct {
		Services map[string]struct {
			Command     []string           `json:"command"`
			Environment map[string]*string `json:"environment"`
			Healthcheck struct {
				Test []string `json:"test"`
			} `json:"healthcheck"`
		} `json:"services"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	web := doc.Services["web"]
	same := func(what string, got, want []string) {
		if strings.Join(got, "\x00") != strings.Join(want, "\x00") {
			t.Errorf("%s: declared %q,\ncompose read %q", what, want, got)
		}
	}
	same("command", web.Command, awkwardText)
	same("healthcheck test", web.Healthcheck.Test, append([]string{"CMD"}, awkwardText...))
	for _, e := range env {
		if got := web.Environment[e.Key]; got == nil || *got != e.Value {
			t.Errorf("env %s: declared %q, compose read %v", e.Key, e.Value, got)
		}
	}
}
