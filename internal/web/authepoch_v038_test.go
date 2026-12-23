package web

import (
	"context"
	"strings"
	"testing"
)

// authEpochTOTP is a TOTP secret the tests turn on to change the auth config (RFC 6238's example value).
const authEpochTOTP = "JBSWY3DPEHPK3PXP"

// authEpochEnableTOTP changes the running auth config as a reload does, without reconciling the epoch.
func authEpochEnableTOTP(t *testing.T, e *testEnv) {
	t.Helper()
	e.srv.cfg.Auth.TOTPSecret = authEpochTOTP
	sec, err := buildSecState(e.srv.cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.srv.sec.Store(sec)
}

func authEpochRefuseDeletes(t *testing.T, e *testEnv) (restore func()) {
	t.Helper()
	if _, err := e.srv.db.Exec(`CREATE TRIGGER authepoch_v038_keep BEFORE DELETE ON sessions BEGIN SELECT RAISE(ABORT, 'authepoch_v038: delete refused'); END`); err != nil {
		t.Fatal(err)
	}
	return func() {
		if _, err := e.srv.db.Exec(`DROP TRIGGER authepoch_v038_keep`); err != nil {
			t.Fatal(err)
		}
	}
}

func authEpochRows(t *testing.T, e *testEnv) int {
	t.Helper()
	var n int
	if err := e.srv.db.QueryRow(`SELECT COUNT(*) FROM sessions`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// checkAuthEpochFailure: after an auth change whose session delete failed, the old session no longer loads,
// the new fingerprint is not stored (the next start or reload retries), the failure is audited, and a session
// made after it still works (the operator can sign in again).
func checkAuthEpochFailure(t *testing.T, e *testEnv, old string) {
	t.Helper()
	ctx := context.Background()
	if _, err := e.srv.sessions.Load(ctx, old); err == nil {
		t.Fatal("a session from before the auth change still loads although its delete failed")
	}
	if got := e.srv.getSetting(ctx, authEpochKey); got == authFingerprint(e.srv.security()) {
		t.Fatal("the new auth fingerprint was stored although the old sessions could not be deleted")
	}
	rows := secAuditRows(t, e, "sessions_revoke")
	if len(rows) != 1 || rows[0].Outcome != "error" || rows[0].Level != "security" || !strings.Contains(rows[0].Detail, "next start or reload") {
		t.Fatalf("audit rows = %+v, want one security error row", rows)
	}
	fresh, err := e.srv.sessions.Create(ctx, "operator", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.sessions.Load(ctx, fresh); err != nil {
		t.Fatalf("a session made after the failed revoke does not load: %v", err)
	}
}

func TestAuthEpochDeleteFailureRefusesOldSessions(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	ctx := context.Background()
	old, err := e.srv.sessions.Create(ctx, "operator", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	authEpochRefuseDeletes(t, e)
	authEpochEnableTOTP(t, e)
	e.srv.reconcileAuthEpoch(ctx)
	checkAuthEpochFailure(t, e, old)
}

// The next reconcile (a start or a reload) deletes the rows and only then stores the fingerprint.
func TestAuthEpochRetriesAfterFailure(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	ctx := context.Background()
	if _, err := e.srv.sessions.Create(ctx, "operator", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	restore := authEpochRefuseDeletes(t, e)
	authEpochEnableTOTP(t, e)
	e.srv.reconcileAuthEpoch(ctx)
	if authEpochRows(t, e) == 0 {
		t.Fatal("precondition: the trigger kept the rows")
	}
	restore()
	e.srv.reconcileAuthEpoch(ctx)
	if n := authEpochRows(t, e); n != 0 {
		t.Errorf("%d session rows left after the retry", n)
	}
	if got := e.srv.getSetting(ctx, authEpochKey); got != authFingerprint(e.srv.security()) {
		t.Errorf("the fingerprint was not stored after the delete succeeded")
	}
	// Settled: an unchanged config keeps the sessions made since.
	fresh, err := e.srv.sessions.Create(ctx, "operator", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	e.srv.reconcileAuthEpoch(ctx)
	if _, err := e.srv.sessions.Load(ctx, fresh); err != nil {
		t.Errorf("a reconcile with an unchanged config revoked a session: %v", err)
	}
}

// The same through a reload (SIGHUP): ReloadWith reconciles the epoch with the reloaded config.
func TestAuthEpochReloadDeleteFailureAndRetry(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	ctx := context.Background()
	old, err := e.srv.sessions.Create(ctx, "operator", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	restore := authEpochRefuseDeletes(t, e)
	next := *e.srv.cfg
	next.Auth.TOTPSecret = authEpochTOTP
	if err := e.srv.ReloadWith(ctx, &next); err != nil {
		t.Fatalf("the reload failed (it must never fail on this): %v", err)
	}
	checkAuthEpochFailure(t, e, old)

	restore()
	again := next
	if err := e.srv.ReloadWith(ctx, &again); err != nil {
		t.Fatal(err)
	}
	if n := authEpochRows(t, e); n != 0 {
		t.Errorf("%d session rows left after the reload's retry", n)
	}
	if got := e.srv.getSetting(ctx, authEpochKey); got != authFingerprint(e.srv.security()) {
		t.Errorf("the fingerprint was not stored after the reload's delete succeeded")
	}
}
