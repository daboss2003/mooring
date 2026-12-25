//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package main

import (
	"strings"
	"testing"
)

// config edit over a key-change record that can't be read, without encryption_key_previous: the settings
// are judged with encryption_key alone and the edit is installed, with a note that the service will not
// start until the record can be read (serve fails on it), as for the other reads that fail.
func TestFix4ConfigEditNotesAnUnreadableRecord(t *testing.T) {
	old, dataDir := docHostText(t, nil)
	sealKeyCheck(t, dataDir, rotOldKey)
	restoreLeakRecord(t, dataDir, nil, `{"from":"x"}`)
	edited := old + "# edited\n"
	fx := docEditFixture(t, old, edited, "")
	code, out := fx.run()
	if code != 0 || mustRead(t, fx.path) != edited {
		t.Fatalf("exit %d, output:\n%s", code, out)
	}
	if want := "note: " + keysUnreadNote(errKeyChangeCorrupt) + "\n"; !strings.Contains(out, want) {
		t.Errorf("want %q in:\n%s", want, out)
	}
}
