package web

import (
	"slices"
	"testing"
)

// The validator refuses publishing Mooring's default listener ports on its own; the ports of the
// configured listeners (a moved dashboard, edge listener, Docker proxy or TCP Caddy admin) are
// added from config.yaml, so an app can't publish the port the dashboard actually listens on.
func TestComposeOptionsReserveTheConfiguredListenerPorts(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.cfg.BindAddr = "127.0.0.1:9100"
	e.srv.cfg.Admin.EdgeListen = "127.0.0.1:9101"
	e.srv.cfg.Docker.ProxyAddr = "127.0.0.1:2400"
	e.srv.cfg.Admin.Listen = "127.0.0.1:2020"
	opts := e.srv.composeOptions()
	got := opts.ReservedPorts
	for p, key := range map[int]string{9100: "bind_addr", 9101: "admin.edge_listen", 2400: "docker.proxy_addr", 2020: "admin.listen"} {
		if !slices.Contains(got, p) {
			t.Errorf("port %d of a configured listener is not reserved: %v", p, got)
		}
		if opts.ReservedPortKeys[p] != key {
			t.Errorf("port %d is named %q in the finding, want %q", p, opts.ReservedPortKeys[p], key)
		}
	}
	if len(e.srv.composeOptions().ProtectedPaths) == 0 {
		t.Error("the protected host paths are missing from the options")
	}
	e.srv.cfg.Admin.Listen = "unix//run/mooring/caddy-admin.sock"
	for _, p := range e.srv.composeOptions().ReservedPorts {
		if p <= 0 || p > 65535 {
			t.Errorf("a unix socket or bad address became port %d", p)
		}
	}
}
