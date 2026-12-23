package edgeerr

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/edgemetrics"
)

// A failed request to a webhook path is recorded without the rest of its path, which can be a webhook URL token:
// on every route's host, as the security logs record it, and still under the route its full path matched.
func TestCollectorRecordsWebhookPathsWithoutTheToken(t *testing.T) {
	const tok = "TOKENtokenTOKENtoken0123"
	file := filepath.Join(t.TempDir(), "e.jsonl")
	store := newWithClock(file, func() time.Time { return time.Unix(1000, 0) })
	idx := edgemetrics.NewHostIndex()
	idx.Set([]edgemetrics.Route{
		{Host: "app.example.com", Key: edgemetrics.Key{App: "shop", Service: "web"}},
		{Host: "app.example.com", PathPrefix: "/webhook", Key: edgemetrics.Key{App: "shop", Service: "hooks"}},
	})
	c := NewCollector(store, idx, &fakeAlerter{})
	c.now = func() int64 { return 1000 }

	for _, uri := range []string{
		"/webhook/" + tok + "?delivery=1",
		"//WebHook//PR//" + tok,
		"/webhooks/keep",
	} {
		c.Ingest([]byte(fmt.Sprintf(`{"status":401,"request":{"host":"app.example.com","uri":%q,"method":"POST","remote_ip":"192.0.2.7"}}`, uri)))
	}

	// The route is chosen on the full path, as before; only the recorded path changes.
	if hooks := store.Errors("shop", "app.example.com", "/webhook", "", 10); len(hooks) != 1 || hooks[0].Path != "/webhook/…" {
		t.Errorf("the /webhook route records the delivery as /webhook/…: %+v", hooks)
	}
	var got []string
	for _, e := range store.Errors("shop", "app.example.com", "", "", 10) {
		got = append(got, e.Path)
	}
	if want := []string{"/webhooks/keep", "/webhook/pr/…"}; strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("whole-host route paths = %q, want %q (newest first; a path that isn't a webhook path kept)", got, want)
	}

	store.Flush()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), tok) {
		t.Errorf("the token is in the route error log file: %s", raw)
	}
	for _, e := range store.Errors("shop", "app.example.com", "/webhook", tok, 10) {
		t.Errorf("a search for the token finds %+v", e)
	}
}
