package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// edgeListenerReq sends one request on the edge listener (admin.edge_listen) from peer, with
// X-Forwarded-For client, through h.
func edgeListenerReq(h http.Handler, method, target, peer, client string, hdr map[string]string) *http.Response {
	r := httptest.NewRequest(method, target, strings.NewReader(""))
	r.RemoteAddr = peer
	r.Header.Set("X-Forwarded-For", client)
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	r = r.WithContext(withFromEdge(r.Context()))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec.Result()
}

// Abuse test: the edge listener is bound to loopback and only Caddy dials it, from loopback. With Docker's
// userland proxy off, an app container can still reach host loopback with crafted packets, so a request on
// the edge listener from any other peer is refused (404 + an allowlist_deny row naming the peer), whatever
// X-Forwarded-For claims. A loopback peer, IPv4 or IPv6, is served as before.
func TestEdgeListenerRefusesNonLoopbackPeer(t *testing.T) {
	e := buildServer(t, []string{"203.0.113.7/32"}, false, nil, "")
	h := e.srv.Handler()
	for _, peer := range []string{"172.17.0.5:40000", "10.0.0.1:40000", "192.0.2.10:40000", "[::ffff:172.17.0.5]:40000", "[fe80::1%eth0]:40000", "[2001:db8::5]:40000"} {
		before := len(secAuditRows(t, e, "allowlist_deny"))
		resp := edgeListenerReq(h, "GET", "/", peer, "203.0.113.7", nil)
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("peer %s with an allowlisted X-Forwarded-For: status %d, want 404", peer, resp.StatusCode)
			continue
		}
		rows := secAuditRows(t, e, "allowlist_deny")
		if len(rows) != before+1 {
			t.Errorf("peer %s: %d new allowlist_deny rows, want 1", peer, len(rows)-before)
			continue
		}
		row := rows[len(rows)-1]
		if !strings.Contains(row.Detail, "request on the edge listener not from loopback") || strings.Contains(row.Detail, "203.0.113.7") {
			t.Errorf("peer %s: audit detail %q (ip %q): want the loopback reason and the peer, never the claimed client", peer, row.Detail, row.IP)
		}
	}
	for _, peer := range []string{"127.0.0.1:40000", "127.0.0.2:40000", "[::1]:40000", "[::ffff:127.0.0.1]:40000"} {
		if resp := edgeListenerReq(h, "GET", "/", peer, "203.0.113.7", nil); resp.StatusCode != http.StatusSeeOther {
			t.Errorf("loopback peer %s with an allowlisted X-Forwarded-For: status %d, want 303 (the login redirect)", peer, resp.StatusCode)
		}
	}
	// The main listener is unchanged: a peer that isn't a trusted proxy is allowlisted on its own address.
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "203.0.113.7:40000"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != http.StatusSeeOther {
		t.Errorf("main listener, allowlisted peer: status %d, want 303", rec.Code)
	}
}

// Abuse test: neither outside plane (the webhooks, the token-CIDR API) is reachable on the edge listener from a
// peer that isn't loopback; from loopback each request reaches its handler.
func TestEdgeListenerNonLoopbackPeerReachesNoOutsidePlane(t *testing.T) {
	pe := newPlaneEnv(t)
	if err := pe.srv.gitStore.SetPreviewEnabled(context.Background(), "shop", true); err != nil {
		t.Fatal(err)
	}
	const container = "172.17.0.5:40000"
	cases := []struct {
		name, method, target, client string
		hdr                          map[string]string
	}{
		// An unsigned call: the handler's 401 shows the call reached it, and nothing is deployed.
		{"push webhook", "POST", "/webhook/" + pe.token, planeOutsider(1), nil},
		{"PR webhook", "POST", "/webhook/pr/" + pe.token, planeOutsider(1), nil},
		{"API", "GET", "/api/v1/status", planeAPIPeer, map[string]string{"Authorization": "Bearer " + pe.bearer}},
	}
	for _, c := range cases {
		if resp := edgeListenerReq(pe.h, c.method, c.target, "127.0.0.1:40000", c.client, c.hdr); resp.StatusCode == http.StatusNotFound {
			t.Errorf("%s from loopback: status 404, want the handler's answer", c.name)
		}
		if resp := edgeListenerReq(pe.h, c.method, c.target, container, c.client, c.hdr); resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s from %s: status %d, want 404", c.name, container, resp.StatusCode)
		}
	}
	if n := pe.canary.hits.Load(); n != 0 {
		t.Errorf("canary routes were reached %d times", n)
	}
}
