package config

import (
	"strings"
	"testing"
)

// A negative interval used to pass the checks and crash the service at start (Go's tickers panic on a
// value that isn't positive). Each is refused, naming its key; left out, each keeps its default.
func TestIntervalsMustBePositive(t *testing.T) {
	for _, c := range []struct{ yaml, key string }{
		{"monitor:\n  poll_interval: -5s\n", "monitor.poll_interval"},
		{"alerting:\n  eval_interval: -1s\n", "alerting.eval_interval"},
		{"alerting:\n  notify_min_interval: -1s\n", "alerting.notify_min_interval"},
		{"alerting:\n  dead_mans_interval: -1m\n", "alerting.dead_mans_interval"},
	} {
		_, err := Parse([]byte(validYAML(t, c.yaml)))
		if err == nil || !strings.Contains(err.Error(), c.key+": must be a positive duration") {
			t.Errorf("%s negative: err = %v", c.key, err)
		}
	}
	if _, err := Parse([]byte(validYAML(t, "monitor:\n  poll_interval: 15s\n"))); err != nil {
		t.Errorf("a positive interval is refused: %v", err)
	}
}

// backups.helper_image becomes an argument of `docker run`: a value that starts with '-' would be read
// as a docker flag. Only an image reference is accepted.
func TestBackupHelperImageMustBeAnImageReference(t *testing.T) {
	digest := "sha256:" + strings.Repeat("ab", 32)
	for _, ok := range []string{"busybox:1.36", "registry.example.com:5000/tools/tar:1.2", "busybox@" + digest, "library/busybox:1.36@" + digest} {
		if _, err := Parse([]byte(validYAML(t, "backups:\n  helper_image: \""+ok+"\"\n"))); err != nil {
			t.Errorf("helper_image %q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"--privileged", "-v=/:/host", "busybox --privileged", "busybox;id", "Busybox:1", "busybox:", "@" + digest} {
		_, err := Parse([]byte(validYAML(t, "backups:\n  helper_image: \""+bad+"\"\n")))
		if err == nil || !strings.Contains(err.Error(), "backups.helper_image: must be an image reference") {
			t.Errorf("helper_image %q: err = %v", bad, err)
		}
	}
}
