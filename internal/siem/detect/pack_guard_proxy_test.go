package detect

import (
	"fmt"
	"os"
	"regexp"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/siem"
)

// Behind a trusted proxy every request reaches the edge from the proxy's address: edge.guarded_path
// counts per client (client_ip), never per proxy, so one client's probes fire it and block the
// client, and two clients behind the proxy with two paths each fire nothing.
func TestPackGuardedPathBehindProxy(t *testing.T) {
	const proxy = "192.0.2.10"
	paths := []string{"/.env", "/.git/config", "/backup.sql", "/id_rsa"}

	h, fr := respHarness(t, false)
	for i, p := range paths[:3] {
		h.feed(guardHitVia(t, time.Duration(i)*time.Second, proxy, addrX, p, curlUA, "", true))
	}
	h.e.flush(false)
	ds := h.detections(t, "edge.guarded_path")
	if len(ds) != 1 || ds[0].Key != addrX {
		t.Fatalf("one client behind the proxy: detections %+v, want one for %s", ds, addrX)
	}
	if got := fr.all(); len(got) != 1 || got[0].Target != addrX || got[0].Action != siem.ResponseBlock || !got[0].Automatic {
		t.Fatalf("one client behind the proxy: requests %+v, want an automatic block of %s", got, addrX)
	}

	h, fr = respHarness(t, false)
	for i, x := range []struct{ client, path string }{{addrX, paths[0]}, {addrY, paths[1]}, {addrX, paths[2]}, {addrY, paths[3]}} {
		h.feed(guardHitVia(t, time.Duration(i)*time.Second, proxy, x.client, x.path, curlUA, "", true))
	}
	h.e.flush(false)
	if ds := h.detections(t, "edge.guarded_path"); len(ds) != 0 {
		t.Fatalf("two clients, two paths each, behind one proxy: detections %+v", ds)
	}
	if got := fr.all(); len(got) != 0 {
		t.Fatalf("two clients behind one proxy: requests %+v", got)
	}
}

var reBuiltinCount = regexp.MustCompile(`(\d+) built-in (?:detection )?rules`)

// The number of built-in rules the docs and the site give is the pack's.
func TestPackCountInDocs(t *testing.T) {
	for _, f := range []string{"../../../docs/security-detections.md", "../../../docs/security-overview.md", "../../../site/index.html"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		ms := reBuiltinCount.FindAllSubmatch(b, -1)
		if len(ms) == 0 {
			t.Errorf("%s: no \"N built-in rules\"", f)
		}
		for _, m := range ms {
			if string(m[1]) != fmt.Sprint(len(pack)) {
				t.Errorf("%s: %q, the pack has %d rules", f, m[0], len(pack))
			}
		}
	}
}
