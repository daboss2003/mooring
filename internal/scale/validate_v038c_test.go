package scale

import (
	"context"
	"testing"
)

// PolicyRow.Validate is SavePolicy's check without the write: the same verdict and the same text for every
// row, so a caller can refuse before it stores anything else.
func TestPolicyRowValidateMatchesSavePolicy(t *testing.T) {
	good := func() PolicyRow {
		return PolicyRow{
			Policy: Policy{Min: 1, Max: 3, UpCPUPct: 80, DownCPUPct: 40, UpMemPct: 80, DownMemPct: 40,
				BreachForSecs: 60, CooldownUpSecs: 60, CooldownDownSecs: 300},
			Enabled: true, PerReplicaMem: 256 << 20, PerReplicaCPU: 500,
		}
	}
	cases := map[string]struct {
		row  func() PolicyRow
		want string // "" = accepted
	}{
		"good": {good, ""},
		"dead band": {func() PolicyRow { pr := good(); pr.UpCPUPct, pr.DownCPUPct = 50, 40; return pr },
			"scaling policy invalid: cpu up/down thresholds must differ by >= 20 points (dead band)"},
		"enabled without reservations": {func() PolicyRow { pr := good(); pr.PerReplicaMem = 0; return pr },
			"scaling requires non-zero per-replica memory and cpu reservations"},
		"disabled without reservations": {func() PolicyRow {
			pr := good()
			pr.Enabled, pr.PerReplicaMem, pr.PerReplicaCPU = false, 0, 0
			return pr
		}, ""},
		// The custom metrics are mirrored into the signals Valid() reads, as SavePolicy does.
		"bad custom signal": {func() PolicyRow {
			pr := good()
			pr.Metrics = []MetricSpec{{Name: "queue", Source: "ops", Up: 5, Down: 10}}
			return pr
		}, "scaling policy invalid: custom signal queue up threshold must be above its down threshold (dead band)"},
		"stale signals ignored": {func() PolicyRow {
			pr := good()
			pr.Signals = []SignalPolicy{{Name: "", Up: 1, Down: 2}}
			return pr
		}, ""},
	}
	st := testStore(t)
	for name, tc := range cases {
		pr := tc.row()
		err := pr.Validate()
		if got := errText(err); got != tc.want {
			t.Errorf("%s: Validate() = %q, want %q", name, got, tc.want)
		}
		if len(pr.Metrics) > 0 && len(pr.Signals) != 0 {
			t.Errorf("%s: Validate must not change the row it checks: %+v", name, pr.Signals)
		}
		serr := st.SavePolicy(context.Background(), Key{App: "shop", Service: name}, tc.row())
		if errText(serr) != errText(err) {
			t.Errorf("%s: SavePolicy = %q, Validate = %q: they must agree", name, errText(serr), errText(err))
		}
		_, stored, perr := st.PolicyFor(Key{App: "shop", Service: name})
		if perr != nil || stored != (tc.want == "") {
			t.Errorf("%s: stored = %v (err %v), want %v", name, stored, perr, tc.want == "")
		}
	}
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
