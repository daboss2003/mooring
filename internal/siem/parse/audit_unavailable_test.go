package parse

import (
	"reflect"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/audit"
)

// A Mooring event refused because the sign-in lockout could not be read or the attempt counted (its detail
// is exactly "lockout unavailable") is marked f.unavailable: true; no other refusal is, "locked out"
// included.
func TestAuditMarksLockoutUnavailable(t *testing.T) {
	ts := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		ev   audit.Event
		want map[string]any
	}{
		{audit.Event{Action: "login", Actor: "operator", IP: "203.0.113.7", Outcome: audit.Deny, Level: audit.Security,
			Detail: "lockout unavailable", UA: "Mozilla/5.0"}, map[string]any{"ua": "Mozilla/5.0", "unavailable": true}},
		{audit.Event{Action: "login", Actor: "operator", Outcome: audit.Deny, Level: audit.Security, Detail: "lockout unavailable"},
			map[string]any{"unavailable": true}},
		{audit.Event{Action: "app_delete", Actor: "operator", Target: "shop", Outcome: audit.Deny, Level: audit.Security,
			Detail: "lockout unavailable"}, map[string]any{"target": "shop", "unavailable": true}},
		{audit.Event{Action: "login", Actor: "operator", Outcome: audit.Deny, Level: audit.Security, Detail: "locked out"}, nil},
		{audit.Event{Action: "login", Actor: "operator", Outcome: audit.Deny, Level: audit.Security, Detail: "invalid password"}, nil},
		{audit.Event{Action: "login", Actor: "operator", Outcome: audit.Deny, Level: audit.Security, Detail: "lockout unavailable: x"}, nil},
		{audit.Event{Action: "login", Actor: "operator", Outcome: audit.OK, Level: audit.Security, Detail: "lockout unavailable"}, nil},
	} {
		e := Audit(ts, c.ev)
		if !reflect.DeepEqual(e.F, c.want) {
			t.Errorf("%+v: F %v, want %v", c.ev, e.F, c.want)
		}
		if e.Msg != c.ev.Detail {
			t.Errorf("%+v: msg %q", c.ev, e.Msg)
		}
		checkEvent(t, e)
	}
}
