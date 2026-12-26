package edge

import "testing"

// Only the registered caps decide GuardLog, per render: the base's own value never reaches a render
// (serve can't know the Caddy a later launch runs).
func TestRenderBaseGuardLogFollowsCaps(t *testing.T) {
	r := &Reconciler{base: BaseConfig{GuardLog: true}}
	if r.renderBase().GuardLog {
		t.Fatal("no caps: GuardLog rendered from the base")
	}
	caps := CaddyCaps{Known: true, GuardLog: true}
	r.SetCaddyCaps(func() CaddyCaps { return caps })
	if !r.renderBase().GuardLog {
		t.Fatal("caps GuardLog: GuardLog off")
	}
	caps.GuardLog = false
	if r.renderBase().GuardLog {
		t.Fatal("caps without GuardLog: GuardLog on")
	}
	caps = CaddyCaps{GuardLog: true}
	if r.renderBase().GuardLog {
		t.Fatal("version not read: GuardLog on")
	}
}

// The base's Refuse0RTT (wanted) reaches a render only while the running Caddy takes allow_0rtt; until
// its version is read the render serves no HTTP/3, so no QUIC listener opens with 0-RTT on.
func TestRenderBaseRefuse0RTTFollowsCaps(t *testing.T) {
	cases := []struct {
		name         string
		want         bool
		caps         *CaddyCaps
		refuse, noH3 bool
	}{
		{"no caps keeps the base", true, nil, true, false},
		{"not wanted", false, &CaddyCaps{Known: true, Refuse0RTT: true}, false, false},
		{"wanted, taken", true, &CaddyCaps{Known: true, Refuse0RTT: true}, true, false},
		{"wanted, older Caddy", true, &CaddyCaps{Known: true}, false, false},
		{"wanted, version not read", true, &CaddyCaps{Refuse0RTT: true}, false, true},
		{"not wanted, version not read", false, &CaddyCaps{}, false, false},
	}
	for _, c := range cases {
		r := &Reconciler{base: BaseConfig{Refuse0RTT: c.want}}
		if c.caps != nil {
			caps := *c.caps
			r.SetCaddyCaps(func() CaddyCaps { return caps })
		}
		b := r.renderBase()
		if b.Refuse0RTT != c.refuse || b.NoHTTP3 != c.noH3 {
			t.Errorf("%s: Refuse0RTT=%v NoHTTP3=%v, want %v %v", c.name, b.Refuse0RTT, b.NoHTTP3, c.refuse, c.noH3)
		}
	}
}
