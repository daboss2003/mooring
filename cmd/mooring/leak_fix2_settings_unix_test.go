//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package main

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
)

// config edit, review round 2 of the key change after a leak: the Caddy note before an install, and the
// words for an unfinished key change (every settings restore is refused until it is complete).

// An edit that declares the key the Caddy record was made with leaked is installed, and says first that
// the restart will refuse the Mooring-owned build.
func TestFix2ConfigEditCaddyNote(t *testing.T) {
	old, dataDir := docHostText(t, nil)
	cfg, err := config.ParseNamed([]byte(old), "config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	sealKeyCheck(t, dataDir, rotOldKey)
	installRecorded(t, cfg, caddyBody(t, "good", "v2.11.2 h1:x")) // under K1, docHost's key
	edited := leakKeysText(old, rotNewKey, rotOldKey)
	next, err := config.ParseNamed([]byte(edited), "config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	note := caddyRestartNote(context.Background(), next, filepath.Join(dataDir, "mooring.db"))
	if !strings.Contains(note, "refuses to run its Caddy build") {
		t.Fatalf("fixture: no Caddy note (%q)", note)
	}
	fx := docEditFixture(t, old, edited, "")
	code, out := fx.run()
	at, installed := strings.Index(out, "note: "+note+"\n"), strings.Index(out, fx.path+" installed")
	if code != 0 || mustRead(t, fx.path) != edited || at < 0 || installed < 0 || at > installed {
		t.Errorf("exit %d; want the Caddy note before the install:\n%s", code, out)
	}
}

// While the key change is unfinished, config edit's notes about settings signed with the leaked key say
// the restore that accepts them is refused until the change is complete.
func TestFix2ConfigEditLeakedUnfinished(t *testing.T) {
	waits := settingsRestoreRefusedUnfinished + ", after that " + settingsLeakedAccept(1)
	for _, done := range []bool{true, false} {
		accept := settingsLeakedAccept(1)
		if !done {
			accept = waits
		}
		t.Run(fmt.Sprintf("installed, done %v", done), func(t *testing.T) {
			old, dataDir := docHostText(t, nil)
			sealKeyCheck(t, dataDir, rotOldKey)
			docAppend(t, dataDir, "monitor:\n  poll_interval: 45s\n") // under K1
			leakRecord(t, dataDir, true, done)
			edited := leakKeysText(old, rotNewKey, rotOldKey)
			fx := docEditFixture(t, old, edited, "")
			code, out := fx.run()
			want := "as the service runs after the restart until they are reviewed and accepted (" + accept + ")\n"
			if code != 0 || mustRead(t, fx.path) != edited || !strings.Contains(out, want) || (done && strings.Contains(out, settingsRestoreRefusedUnfinished)) {
				t.Errorf("done %v: exit %d; want %q in:\n%s", done, code, want, out)
			}
		})
		t.Run(fmt.Sprintf("refused, done %v", done), func(t *testing.T) {
			old, dataDir := docHostText(t, docNoACME)
			sealKeyCheck(t, dataDir, rotOldKey)
			docAppend(t, dataDir, docACMEDoc) // under K1
			leakRecord(t, dataDir, true, done)
			fx := docEditFixture(t, old, leakKeysText(old, rotNewKey, rotOldKey), "x\n")
			code, out := fx.run()
			want := "Set the keys named above in config.yaml; after the restart, " + accept + "\n"
			if code == 0 || mustRead(t, fx.path) != old || !strings.Contains(out, want) || (done && strings.Contains(out, settingsRestoreRefusedUnfinished)) {
				t.Errorf("done %v: exit %d; want %q in:\n%s", done, code, want, out)
			}
		})
	}
}
