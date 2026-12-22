//go:build unix

package main

import (
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/settingsstore"
)

// config edit names a wrong encryption_key as a key mismatch, not as settings that fail their check.
func TestConfigEditNoteNamesAKeyMismatch(t *testing.T) {
	v := &settingsstore.Version{ID: 3}
	mismatch := tamperedEditNote(settingsState{Version: v, Tampered: true, KeyMismatch: true})
	if !strings.Contains(mismatch, settingsKeyMismatchText) || !strings.Contains(mismatch, settingsKeyMismatchFix) ||
		strings.Contains(mismatch, settingsTamperedText) {
		t.Errorf("key mismatch note: %q", mismatch)
	}
	tampered := tamperedEditNote(settingsState{Version: v, Tampered: true})
	if !strings.Contains(tampered, settingsTamperedText) || strings.Contains(tampered, settingsKeyMismatchText) {
		t.Errorf("tampered note: %q", tampered)
	}
}
