package main

import "testing"

// export and adopt without --yes, readers like list and get, say what to do over a newest version this
// release can't read (another release stored it) rather than only the parser's refusal.
func TestCliFix5bExportAndAdoptAdviseOnAnUnreadableVersion(t *testing.T) {
	want := "mooring settings: version 2 can't be read by this version of Mooring (another version stored it). To fix it: " + cliFix5UnreadableFix + "\n"
	for _, args := range [][]string{{"export"}, {"adopt"}} {
		t.Run(args[0], func(t *testing.T) {
			cfgPath, dataDir := cliFix5UnreadableHost(t)
			out, errOut, code := cliSettingsRun(t, append(args, "--config", cfgPath)...)
			if code != 1 || out != "" || errOut != want {
				t.Errorf("%v: exit %d\nstdout: %q\nstderr: %q\nwant stderr: %q", args, code, out, errOut, want)
			}
			if n := len(cliSettingsVersions(t, dataDir, effTestKey(t))); n != 2 {
				t.Errorf("%v stored a version: %d", args, n)
			}
		})
	}
}
