package web

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/secret"
)

// In review mode an operator's start, restart or redeploy refused for a finding review mode doesn't waive (the
// fill limit) lists only the findings that refuse it: a finding review mode waives (a key written twice) is not
// one, and is not listed as if it were. Outside review mode both are listed.
func TestLifecycleReviewModeRefusalListsOnlyTheRefusingFindings(t *testing.T) {
	calls := lcDocker(t, "")
	e, wd := lcEnv(t, false)
	e.srv.snapFn = lcSnapshots(calls, wd, []monitor.ServiceStatus{{Service: "api", ContainerID: lcAPI1, State: "running"}})
	if _, err := e.srv.envStore.Save(context.Background(), "shop", []envstore.Entry{{Key: "BIG", Value: secret.New(strings.Repeat("x", 1<<20))}}, "op"); err != nil {
		t.Fatal(err)
	}
	var env strings.Builder
	for i := range 17 { // 17 MiB once filled in: over the 16 MiB fill limit
		fmt.Fprintf(&env, "      A%d: ${BIG}\n", i)
	}
	if err := e.srv.writeComposeFile("shop", []byte("services:\n  api:\n    image: nginx:1.27\n    hostname: api\n    hostname: api\n    environment:\n"+env.String())); err != nil {
		t.Fatal(err)
	}
	res := e.srv.validateAppCompose("shop", e.srv.composeEnv(&monitor.App{Project: "shop", WorkingDir: wd}))
	var waived string
	for _, v := range res.Violations {
		if !v.Hard && strings.Contains(v.String(), "is written twice") {
			waived = v.String()
		}
	}
	if waived == "" || len(res.Refusing(true)) == 0 {
		t.Fatalf("the test's premise: a waivable finding (a key written twice) and a hard one: %+v", res.Violations)
	}
	for _, review := range []bool{true, false} {
		e.srv.cfg.ComposeValidation.Mode = config.EditorStrict
		if review {
			e.srv.cfg.ComposeValidation.Mode = config.EditorReview
		}
		for _, c := range []struct{ action, query string }{{"start", "now=1"}, {"restart", "now=1"}, {"redeploy", "now=1"}, {"restart", ""}} {
			code, body := lcDoCode(e, "api", c.action, c.query)
			if code != http.StatusUnprocessableEntity || !strings.HasPrefix(body, c.action+" blocked by the compose validator:\n  - ") ||
				!strings.Contains(body, "more than 16 MiB together once their variables are filled in") {
				t.Fatalf("review %v, %+v: %d %q", review, c, code, body)
			}
			if listed := strings.Contains(body, waived); listed != !review {
				t.Fatalf("review %v, %+v: the waived finding %q listed %v:\n%s", review, c, waived, listed, body)
			}
		}
	}
	if got := calls(); len(got) != 0 {
		t.Fatalf("a refused action made a docker call: %q", got)
	}
}
