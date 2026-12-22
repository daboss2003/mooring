package config

import "testing"

func TestCatchAllConsent(t *testing.T) {
	dns := &EdgeDNS01{Provider: "cloudflare", APIToken: "t"}
	cfg := func(base string, defCatchAll bool, named ...EdgeBaseDomain) *Config {
		c := &Config{}
		c.Edge.BaseDomain = base
		if base != "" {
			c.Edge.DNS01 = dns
			c.Edge.CatchAll = defCatchAll
		}
		c.Edge.BaseDomains = named
		return c
	}
	ns := func(name, domain string, catchAll bool) EdgeBaseDomain {
		return EdgeBaseDomain{Name: name, Domain: domain, DNS01: dns, CatchAll: catchAll}
	}
	started := cfg("old.example.com", true, ns("shop", "shop.example.net", true), ns("blog", "blog.example.org", false))

	cases := []struct {
		name string
		live *Config
		apex string
		want bool
	}{
		{"unchanged default", started, "old.example.com", true},
		{"unchanged named", started, "shop.example.net", true},
		{"no live config", nil, "old.example.com", true},
		{"started without consent", started, "blog.example.org", false},
		{"apex not served at start", started, "new.example.com", false},
		{"default catch_all turned off live", cfg("old.example.com", false, ns("shop", "shop.example.net", true)), "old.example.com", false},
		{"named catch_all turned off live", cfg("old.example.com", true, ns("shop", "shop.example.net", false)), "shop.example.net", false},
		{"pending base_domain change keeps consent", cfg("new.example.com", true, ns("shop", "shop.example.net", true)), "old.example.com", true},
		{"pending base_domain change with catch_all off", cfg("new.example.com", false, ns("shop", "shop.example.net", true)), "old.example.com", false},
		{"pending domain rename of a named namespace keeps consent", cfg("old.example.com", true, ns("shop", "shop2.example.net", true)), "shop.example.net", true},
		{"turned on live only applies at restart", cfg("old.example.com", true, ns("blog", "blog.example.org", true)), "blog.example.org", false},
		{"namespace removed live keeps consent until restart", cfg("old.example.com", true), "shop.example.net", true},
		{"apex case and spaces", started, " OLD.Example.com ", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := CatchAllConsent(started, tc.live, tc.apex); got != tc.want {
				t.Errorf("CatchAllConsent(%q) = %v, want %v", tc.apex, got, tc.want)
			}
		})
	}
	if CatchAllConsent(nil, started, "old.example.com") {
		t.Error("no start config: no consent")
	}
	noDNS := cfg("old.example.com", true)
	noDNS.Edge.DNS01 = nil
	if CatchAllConsent(noDNS, noDNS, "old.example.com") {
		t.Error("a namespace without dns01 at start never consents")
	}
}
