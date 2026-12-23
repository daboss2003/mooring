package web

import (
	"context"
	"net/netip"
	"time"
)

// APIDeployRanges returns the union of the address ranges of active API tokens that hold a deploy
// scope (deploy:write), for the edge's API deploy route (edge.Reconciler.SetAPIDeployRanges). It is
// lock-free and quick (a precomputed snapshot), and the slice it returns is never modified.
//
// The snapshot is recomputed with the token-range union (secState.apiDeployRanges): at start, on a
// reload, every tokenUnionRefreshEvery, and when a token is revoked on the dashboard; a change asks
// the edge to reconcile (apiDeployRangesChanged).
func (s *Server) APIDeployRanges() []netip.Prefix {
	if sec := s.security(); sec != nil {
		return sec.apiDeployRanges
	}
	return nil
}

// apiDeployReconcileTimeout bounds the edge reconcile a change of the API deploy ranges starts.
const apiDeployReconcileTimeout = 30 * time.Second

// apiDeployRangesChanged asks the edge to render the new API deploy ranges now rather than at its
// next periodic reconcile: a revoked deploy token's ranges leave the edge at once. The reconcile
// runs on its own goroutine, bounded, and reads APIDeployRanges itself, so a later change is never
// undone by an earlier one finishing late. A failure is logged; the periodic reconcile retries.
func (s *Server) apiDeployRangesChanged() {
	if s.apiDeployKick != nil {
		s.apiDeployKick()
		return
	}
	if s.edgeRecon == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), apiDeployReconcileTimeout)
		defer cancel()
		if err := s.edgeRecon.Reconcile(ctx); err != nil && s.log != nil {
			s.log.Warn("edge: reconcile after the API deploy ranges changed failed; the periodic reconcile retries", "err", err)
		}
	}()
}
