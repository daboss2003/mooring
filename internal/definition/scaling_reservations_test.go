package definition

import (
	"strings"
	"testing"
)

// A negative per-copy reservation used to pass and wrap around in the scaler's capacity math. A new file
// with one is refused at its line; a stored definition with one still reads.
func TestScalingReservationsMustNotBeNegative(t *testing.T) {
	for _, key := range []string{"per_replica_mem_mib", "per_replica_cpu_milli"} {
		src := "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: shop}\nspec:\n  compose:\n    source: generated\n    services:\n" +
			"      web:\n        image: nginx:1.27\n" +
			"  scaling:\n    - service: web\n      min: 1\n      max: 3\n      " + key + ": -1\n"
		_, err := ParseNamed([]byte(src), "mooring.yaml")
		want := `scaling "web": ` + key + ` must be >= 0`
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "mooring.yaml:14:") {
			t.Errorf("%s: err = %v, want %q at line 14", key, err, want)
		}
		if _, err := ParseStored([]byte(src)); err != nil {
			t.Errorf("%s: a stored definition must still read: %v", key, err)
		}
	}
}
