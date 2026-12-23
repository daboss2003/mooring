package web

import (
	"context"
	"testing"
)

// Deleting an app revokes its app-scoped tokens; their deploy ranges must leave the edge at once,
// not at the next periodic refresh.
func TestAppDeleteDropsDeployRanges(t *testing.T) {
	ae := newDeployRangesEnv(t)
	ctx := context.Background()
	ae.mint(t, []string{"deploy:write:shop"}, []string{"198.51.100.0/24"})
	ae.srv.refreshTokenUnion(ctx)
	if got := ae.ranges(); len(got) != 1 {
		t.Fatalf("before the delete: ranges %v, want one", got)
	}
	_, _ = ae.srv.teardownApp(ctx, "shop")
	if got := ae.ranges(); len(got) != 0 {
		t.Fatalf("after deleting the app: deploy ranges %v, want none", got)
	}
}
