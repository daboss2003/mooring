package web

import (
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/siem"
)

// A segment that waits (its place in the bucket holds a different seal) is no failing archive:
// uploads work. The page says why the count of waiting segments does not go down, as a notice,
// and the card stays "On".
func TestSecurityStatusShowsAWaitingSegmentsReason(t *testing.T) {
	f := &fakeSecurityLogs{status: siem.Status{
		Enabled: true, ArchiveOn: true, ArchiveBehind: 1,
		ArchiveNote: "segment web-1 (hour 2026-11-22 14:00 UTC, number 1) was not uploaded: its place in the bucket already holds a different seal",
	}}
	e := securityEnv(t, f)
	_, body := e.get(t, "/security/status", e.loginAs(t, "operator"))
	want := `<div class="notice notice-warn" role="status">A segment is waiting: segment web-1 (hour 2026-11-22 14:00 UTC, number 1) was not uploaded: its place in the bucket already holds a different seal</div>`
	if !strings.Contains(body, want) {
		t.Errorf("status partial lacks the waiting segment's reason:\n%s", body)
	}
	if strings.Contains(body, "The S3 archive is failing") || strings.Contains(body, `class="stat-card is-down"`) ||
		!strings.Contains(body, `<div class="stat-value sec-stat-value">On</div>`) {
		t.Errorf("a waiting segment must not mark the archive as failing:\n%s", body)
	}

	// While the archive is failing, the failure is what is shown: one box, not two.
	f.status.ArchiveErr = "the provider is failing"
	_, body = e.get(t, "/security/status", e.loginAs(t, "operator"))
	if strings.Contains(body, "A segment is waiting") || !strings.Contains(body, "The S3 archive is failing: the provider is failing") {
		t.Errorf("a failing archive shows its failure only:\n%s", body)
	}

	// No note, no notice.
	f.status.ArchiveErr, f.status.ArchiveNote = "", ""
	_, body = e.get(t, "/security/status", e.loginAs(t, "operator"))
	if strings.Contains(body, "A segment is waiting") {
		t.Errorf("no note, but a notice is shown:\n%s", body)
	}
}
