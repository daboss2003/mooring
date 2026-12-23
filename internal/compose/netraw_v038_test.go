package compose_test

import (
	"testing"

	"github.com/daboss2003/mooring/internal/compose"
)

// cap_drop is allowed in exactly the form the generator writes — the single entry NET_RAW, in
// flow or block style. Every other cap_drop, and every cap_add, is refused.
func TestCapDropOnlyNetRaw(t *testing.T) {
	for _, kv := range []string{
		"cap_drop: [NET_RAW]",
		"cap_drop:\n      - NET_RAW",
		"cap_drop: [\"NET_RAW\"]",
	} {
		t.Run(kv, func(t *testing.T) {
			wantOK(t, validateIn(t, abuseRunDir, svcHead+"    "+kv+"\n", compose.Options{}))
		})
	}
	for kv, want := range map[string]string{
		"cap_drop: [ALL]":              "cap_drop must be [NET_RAW]",
		"cap_drop: [NET_RAW, CHOWN]":   "cap_drop must be [NET_RAW]",
		"cap_drop: [NET_RAW, NET_RAW]": "cap_drop must be [NET_RAW]",
		"cap_drop: [CAP_NET_RAW]":      "cap_drop must be [NET_RAW]",
		"cap_drop: [net_raw]":          "cap_drop must be [NET_RAW]",
		"cap_drop: []":                 "cap_drop must be [NET_RAW]",
		"cap_drop: NET_RAW":            "cap_drop must be [NET_RAW]",
		"cap_drop: {NET_RAW: true}":    "cap_drop must be [NET_RAW]",
		"cap_drop: [\"${X}\"]":         "cap_drop must be [NET_RAW]",
		"cap_drop: [[NET_RAW]]":        "cap_drop must be [NET_RAW]",
		"cap_add: [NET_RAW]":           "cap_add is forbidden",
		"cap_add: [NET_ADMIN]":         "cap_add is forbidden",
	} {
		t.Run(kv, func(t *testing.T) {
			wantRefused(t, validateIn(t, abuseRunDir, svcHead+"    "+kv+"\n", compose.Options{}), want)
		})
	}
	// With the variable set to NET_RAW it is still refused: the generator never writes one.
	res := compose.ValidateBytes([]byte(svcHead+"    cap_drop: [\"${X}\"]\n"), compose.Env{"X": "NET_RAW"}, abuseRunDir, compose.Options{})
	wantRefused(t, res, "cap_drop must be [NET_RAW]")
}
