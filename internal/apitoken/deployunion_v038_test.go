package apitoken

import (
	"context"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/store"
)

func prefixes(t *testing.T, ss ...string) []netip.Prefix {
	t.Helper()
	out := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func prefixStrings(ps []netip.Prefix) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.String())
	}
	return out
}

// Only active tokens that hold a deploy:write scope contribute their ranges; read-only, revoked and expired
// tokens don't; a 0-bit range is never in it; each range is listed once, sorted.
func TestDeployCIDRUnion(t *testing.T) {
	const now = int64(1_000_000)
	recs := []Record{
		{ID: "deploy", Scopes: []string{"deploy:write:shop"}, CIDRs: prefixes(t, "203.0.113.0/24", "198.51.100.0/25"), ExpiresAt: now + 60},
		{ID: "read-only", Scopes: []string{"status:read", "metrics:read"}, CIDRs: prefixes(t, "192.0.2.0/24"), ExpiresAt: now + 60},
		{ID: "revoked", Scopes: []string{"deploy:write:shop"}, CIDRs: prefixes(t, "10.1.0.0/16"), ExpiresAt: now + 60, Revoked: true},
		{ID: "expired", Scopes: []string{"deploy:write:shop"}, CIDRs: prefixes(t, "10.2.0.0/16"), ExpiresAt: now},
		{ID: "catch-all", Scopes: []string{"deploy:write:api"}, CIDRs: prefixes(t, "0.0.0.0/0", "::/0", "10.3.0.0/16"), ExpiresAt: now + 60},
		{ID: "mixed", Scopes: []string{"status:read", "deploy:write:api"}, CIDRs: prefixes(t, "2001:db8::/48", "203.0.113.0/24"), ExpiresAt: now + 60},
		{ID: "not-a-deploy-scope", Scopes: []string{"deploy:write", "deploy:write:"}, CIDRs: prefixes(t, "10.4.0.0/16"), ExpiresAt: now + 60},
	}
	got := prefixStrings(DeployCIDRUnion(recs, now))
	want := []string{"10.3.0.0/16", "198.51.100.0/25", "203.0.113.0/24", "2001:db8::/48"}
	if !slices.Equal(got, want) {
		t.Errorf("DeployCIDRUnion = %v, want %v", got, want)
	}
	if got := DeployCIDRUnion(nil, now); len(got) != 0 {
		t.Errorf("no tokens: %v", got)
	}
}

// The store reads the same union from the token table.
func TestStoreActiveDeployCIDRUnion(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "tok.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	s := NewStore(db)
	now := time.Now()
	mint := func(scopes, cidrs []string) Record {
		m, err := Mint(scopes, cidrs, time.Hour, now)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Insert(ctx, m.Record, "test", now); err != nil {
			t.Fatal(err)
		}
		return m.Record
	}
	mint([]string{"deploy:write:shop"}, []string{"198.51.100.0/24"})
	mint([]string{"status:read"}, []string{"192.0.2.0/24"})
	gone := mint([]string{"deploy:write:shop"}, []string{"203.0.113.0/24"})
	if err := s.Revoke(ctx, gone.ID); err != nil {
		t.Fatal(err)
	}
	got, err := s.ActiveDeployCIDRUnion(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"198.51.100.0/24"}; !slices.Equal(prefixStrings(got), want) {
		t.Errorf("ActiveDeployCIDRUnion = %v, want %v", prefixStrings(got), want)
	}
}
