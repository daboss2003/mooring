package web

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/apitoken"
)

// deployRangesEnv is a server with a token store and a counter in place of the edge reconcile that a change of
// the deploy ranges asks for.
type deployRangesEnv struct {
	*testEnv
	ts    *apitoken.Store
	kicks int
}

func newDeployRangesEnv(t *testing.T) *deployRangesEnv {
	t.Helper()
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	ae := &deployRangesEnv{testEnv: e, ts: apitoken.NewStore(e.srv.db)}
	e.srv.apiTokens = ae.ts
	e.srv.apiDeployKick = func() { ae.kicks++ }
	return ae
}

func (ae *deployRangesEnv) mint(t *testing.T, scopes, cidrs []string) apitoken.Record {
	t.Helper()
	now := time.Now()
	m, err := apitoken.Mint(scopes, cidrs, time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := ae.ts.Insert(context.Background(), m.Record, "test", now); err != nil {
		t.Fatal(err)
	}
	return m.Record
}

func (ae *deployRangesEnv) ranges() []string { return prefixStrs(ae.srv.APIDeployRanges()) }

func prefixStrs[T interface{ String() string }](ps []T) []string {
	out := []string{}
	for _, p := range ps {
		out = append(out, p.String())
	}
	return out
}

// The deploy ranges follow the token table wherever the token-range union does (the periodic refresh, a
// revoke on the dashboard, a reload), count only active deploy:write tokens, and each change asks the edge to
// reconcile once; a change that leaves them as they were asks nothing.
func TestAPIDeployRangesFollowTokens(t *testing.T) {
	ae := newDeployRangesEnv(t)
	ctx := context.Background()
	if got := ae.ranges(); len(got) != 0 {
		t.Fatalf("no tokens: %v", got)
	}
	deploy := ae.mint(t, []string{"deploy:write:shop"}, []string{"198.51.100.0/24"})
	ae.srv.refreshTokenUnion(ctx)
	if got := ae.ranges(); !slices.Equal(got, []string{"198.51.100.0/24"}) || ae.kicks != 1 {
		t.Fatalf("after minting a deploy token: ranges %v, %d kicks; want [198.51.100.0/24], 1", got, ae.kicks)
	}
	// A read-only token joins the token-range union but not the deploy ranges: no kick.
	ae.mint(t, []string{"status:read"}, []string{"203.0.113.0/24"})
	ae.srv.refreshTokenUnion(ctx)
	if got := ae.ranges(); !slices.Equal(got, []string{"198.51.100.0/24"}) || ae.kicks != 1 {
		t.Fatalf("after minting a read-only token: ranges %v, %d kicks", got, ae.kicks)
	}
	if got := prefixStrs(ae.srv.security().tokenCIDRUnion); len(got) != 2 {
		t.Fatalf("the token-range union = %v, want both tokens' ranges", got)
	}

	// Revoked on the dashboard: out at once.
	sess, csrf := ae.authed(t)
	resp := ae.req(t, "POST", "/settings/api-tokens/revoke", "127.0.0.1:1", map[string]string{"Origin": "https://example.com"},
		[]*http.Cookie{sess, csrf}, url.Values{"id": {deploy.ID}, "csrf_token": {csrf.Value}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("revoke = %d", resp.StatusCode)
	}
	if got := ae.ranges(); len(got) != 0 || ae.kicks != 2 {
		t.Fatalf("after the revoke: ranges %v, %d kicks; want none, 2", got, ae.kicks)
	}

	// Minted from the CLI, picked up by a reload.
	ae.mint(t, []string{"deploy:write:api"}, []string{"192.0.2.0/24"})
	next := *ae.srv.cfg
	if err := ae.srv.ReloadWith(ctx, &next); err != nil {
		t.Fatal(err)
	}
	if got := ae.ranges(); !slices.Equal(got, []string{"192.0.2.0/24"}) || ae.kicks != 3 {
		t.Fatalf("after a reload: ranges %v, %d kicks; want [192.0.2.0/24], 3", got, ae.kicks)
	}
	// A reload that changes nothing asks nothing.
	again := *ae.srv.cfg
	if err := ae.srv.ReloadWith(ctx, &again); err != nil {
		t.Fatal(err)
	}
	if ae.kicks != 3 {
		t.Errorf("an unchanged reload asked for %d more reconciles", ae.kicks-3)
	}
}

// At start the ranges come from the token table, before any refresh.
func TestAPIDeployRangesAtStart(t *testing.T) {
	ae := newDeployRangesEnv(t)
	ae.mint(t, []string{"deploy:write:shop"}, []string{"198.51.100.0/24"})
	s, err := New(ae.srv.cfg, Deps{DB: ae.srv.db, APITokens: ae.ts})
	if err != nil {
		t.Fatal(err)
	}
	if got := prefixStrs(s.APIDeployRanges()); !slices.Equal(got, []string{"198.51.100.0/24"}) {
		t.Errorf("APIDeployRanges at start = %v", got)
	}
}
