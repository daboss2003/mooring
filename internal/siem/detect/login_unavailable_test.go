package detect

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/audit"
)

// The three rules that count failed Mooring sign-ins.
var signInFailureRules = []string{"mooring.login_bruteforce", "mooring.login_spray", "mooring.login_success_after_failures"}

// signIns feeds Mooring sign-ins from one address through the real audit parser: each is "ok" (a success) or
// the detail of a refusal. user picks the account of the i-th one.
func signIns(h *harness, start time.Duration, ip string, user func(i int) string, outcomes ...string) {
	for i, o := range outcomes {
		ev := audit.Event{Actor: user(i), IP: ip, Action: "login", Outcome: audit.Deny, Level: audit.Security, Detail: o}
		if o == "ok" {
			ev.Outcome, ev.Detail = audit.OK, ""
		}
		h.mooring(start+time.Duration(i)*time.Second, ev, lagos)
	}
}

func repeat(s string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = s
	}
	return out
}

func signInDetections(t *testing.T, h *harness) map[string]int {
	t.Helper()
	got := ruleIDs(h.all(t))
	out := map[string]int{}
	for _, id := range signInFailureRules {
		if got[id] > 0 {
			out[id] = got[id]
		}
	}
	return out
}

func operator(int) string { return "operator" }

// users spreads the sign-ins over 6 accounts: enough for the spray rule.
func users(i int) string { return fmt.Sprint("user", i%6) }

// A sign-in refused because the lockout could not be read or the attempt counted ("lockout unavailable", a
// database fault) checked no password: the sign-in rules don't count it. A burst of them from one address,
// over many accounts, then a success, makes no detection.
func TestPackSignInRulesSkipLockoutUnavailable(t *testing.T) {
	h := newHarness(t, false)
	signIns(h, 0, "203.0.113.60", users, append(repeat("lockout unavailable", 12), "ok")...)
	if got := signInDetections(t, h); len(got) != 0 {
		t.Fatalf("12 refusals while sign-in was unavailable, then a success: %v", got)
	}

	h = newHarness(t, false)
	signIns(h, 0, "203.0.113.61", operator, append(repeat("lockout unavailable", 5), "ok")...)
	if got := signInDetections(t, h); len(got) != 0 {
		t.Fatalf("5 refusals while sign-in was unavailable, then a success: %v", got)
	}
}

// Refusals while the account is locked out still count, as do wrong passwords: only "lockout unavailable"
// is left out, so it never makes up the count of the others.
func TestPackSignInRulesCountLockedOutAndRealFailures(t *testing.T) {
	cases := []struct {
		name     string
		outcomes []string
		user     func(int) string
		want     map[string]int
	}{
		{"10 locked out over 6 accounts, then a success", append(repeat("locked out", 10), "ok"), users,
			map[string]int{"mooring.login_bruteforce": 1, "mooring.login_spray": 1, "mooring.login_success_after_failures": 1}},
		{"10 wrong passwords", repeat("invalid password", 10), operator, map[string]int{"mooring.login_bruteforce": 1}},
		{"9 wrong passwords and 5 unavailable", append(repeat("invalid password", 9), repeat("lockout unavailable", 5)...), operator,
			map[string]int{}},
		{"9 wrong passwords and 1 locked out", append(repeat("invalid password", 9), "locked out"), operator,
			map[string]int{"mooring.login_bruteforce": 1}},
		{"4 wrong passwords, 3 unavailable, a success", append(append(repeat("invalid password", 4), repeat("lockout unavailable", 3)...), "ok"),
			operator, map[string]int{}},
		{"4 wrong passwords, 1 locked out, a success", append(append(repeat("invalid password", 4), "locked out"), "ok"), operator,
			map[string]int{"mooring.login_success_after_failures": 1}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t, false)
			signIns(h, 0, "203.0.113.62", c.user, c.outcomes...)
			if got := signInDetections(t, h); fmt.Sprint(got) != fmt.Sprint(c.want) {
				t.Fatalf("detections %v, want %v", got, c.want)
			}
		})
	}
}

// The pack's rules are stored as their tunables only: an install that changed a sign-in rule before keeps its
// settings, and the rule's query is this version's, so its unavailable refusals don't count either.
func TestStoredSignInRuleTakesTheNewQuery(t *testing.T) {
	h := newHarness(t, true)
	ctx := context.Background()
	r, _ := findRule(t, h.e, "mooring.login_bruteforce")
	r.Count = 3
	if err := h.e.SaveRule(ctx, r); err != nil {
		t.Fatal(err)
	}
	h.reopen(t)
	got, _ := findRule(t, h.e, "mooring.login_bruteforce")
	if got.Count != 3 || got.Query != packByID["mooring.login_bruteforce"].Query {
		t.Fatalf("stored rule: count %d query %q", got.Count, got.Query)
	}
	signIns(h, 0, "203.0.113.63", operator, repeat("lockout unavailable", 5)...)
	if n := ruleIDs(h.all(t))["mooring.login_bruteforce"]; n != 0 {
		t.Fatalf("5 unavailable refusals with a stored count of 3: %d detections", n)
	}
	signIns(h, 10*time.Second, "203.0.113.63", operator, repeat("locked out", 3)...)
	if n := ruleIDs(h.all(t))["mooring.login_bruteforce"]; n != 1 {
		t.Fatalf("3 locked-out refusals with a stored count of 3: %d detections", n)
	}
}
