package web

import (
	"context"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/l4"
)

// Another app's newest stored definition that fails its check (a key change, an edited row) does not
// block an L4 deploy: that app is left out of the published-port check; every other app is still
// checked.
func TestL4CollisionCheckSkipsAnUnreadableDefinition(t *testing.T) {
	const on53 = `l4 route 53/udp is already in use by app "beta", which publishes it on service "dns"`
	cases := map[string]struct {
		betaPublishes string // "" = no app beta
		want          string // "" = not refused
	}{
		"only the bad app":          {"", ""},
		"another app still checked": {alphaPublishes53, on53},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			p := newPacedServer(t, map[string]string{"dns": "coredns/coredns:1.11.1"}, nil)
			p.e.srv.l4Routes = l4.NewRouteStore(p.e.srv.db)
			p.e.srv.defStore = definition.NewStore(p.e.srv.db, make([]byte, 32))
			ctx := context.Background()
			save := func(yaml string) {
				t.Helper()
				d, err := definition.Parse([]byte(yaml))
				if err != nil {
					t.Fatal(err)
				}
				if _, err := p.e.srv.defStore.SaveCanonical(ctx, d, "git deploy: abc1234", strings.Repeat("ab", 20)); err != nil {
					t.Fatal(err)
				}
			}
			save(alphaYAML(alphaPublishes53))
			if _, err := p.e.srv.db.Exec(`UPDATE definition_versions SET hmac = ? WHERE slug = 'alpha'`, make([]byte, 32)); err != nil {
				t.Fatal(err)
			}
			if tc.betaPublishes != "" {
				save(strings.Replace(alphaYAML(tc.betaPublishes), "slug: alpha", "slug: beta", 1))
			}
			p.connect(t, kernelYAML)
			_, err := p.deploy(false)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("deploy: %v\n%s", err, p.output())
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
}
