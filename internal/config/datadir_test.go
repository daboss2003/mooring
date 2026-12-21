package config

import (
	"strings"
	"testing"
)

// data_dir decides where the apps, their compose files and the backups live, and the validator's
// protected-path check is derived from it. A relative path, the file system root, or an unclean
// spelling (a trailing slash put the apps root inside data_dir) must not reach that code.
func TestDataDirMustBeAnAbsoluteDirectoryOtherThanTheRoot(t *testing.T) {
	for _, c := range []struct {
		in, want, refusal string
	}{
		{"/var/lib/mooring", "/var/lib/mooring", ""},
		{"/var/lib/mooring/", "/var/lib/mooring", ""},
		{"/srv//mooring/./state/", "/srv/mooring/state", ""},
		{"/", "", "data_dir: must not be the root directory"},
		{"//", "", "data_dir: must not be the root directory"},
		{"var/lib/mooring", "", "data_dir: must be an absolute path"},
		{"./state", "", "data_dir: must be an absolute path"},
	} {
		cfg, err := Parse([]byte(validYAML(t, "data_dir: \""+c.in+"\"\n")))
		if c.refusal != "" {
			if err == nil || !strings.Contains(err.Error(), c.refusal) {
				t.Errorf("data_dir %q: err = %v, want %q", c.in, err, c.refusal)
			}
			continue
		}
		if err != nil {
			t.Errorf("data_dir %q refused: %v", c.in, err)
			continue
		}
		if cfg.DataDir != c.want {
			t.Errorf("data_dir %q = %q, want %q", c.in, cfg.DataDir, c.want)
		}
	}
}
