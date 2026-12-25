package main

import (
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/settingsstore"
)

// doctor and config check name a newest settings version signed with a key declared leaked, and say how
// to accept it, instead of the integrity failure's restore-or-reset advice. The JSON state stays
// "tampered"; the note says why.
func TestSettingsSummaryLeaked(t *testing.T) {
	st := settingsState{Version: &settingsstore.Version{ID: 7}, Tampered: true}
	plain := summarizeSettings(st, config.Sources{}, nil)
	if plain.State != settingsTampered || plain.Note != "" || !strings.Contains(plain.text(), settingsTamperedText) {
		t.Fatalf("not leaked: %+v %q", plain, plain.text())
	}
	if r := settingsResult(st, config.Sources{}, nil); r.fix != settingsRecoverFix {
		t.Errorf("not leaked: doctor fix %q", r.fix)
	}

	st.Leaked = true
	s := summarizeSettings(st, config.Sources{}, nil)
	if s.State != settingsTampered || s.Note != settingsLeakedNote {
		t.Fatalf("leaked: %+v", s)
	}
	if got := s.text(); got != settingsLeakedText(7) || strings.Contains(got, settingsTamperedText) {
		t.Errorf("leaked: text %q", got)
	}
	r := settingsResult(st, config.Sources{}, nil)
	if r.state != "fail" || r.fix != settingsLeakedAccept(7) || !strings.Contains(r.detail, "declared leaked") {
		t.Errorf("leaked: doctor line %+v", r)
	}
}
