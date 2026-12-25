package main

import (
	"os"
	"regexp"
	"testing"
)

// The scaler's skip sets come from the self-heal store through scale's readers, which pass a read error on (the
// tick then scales nothing) instead of reading it as "nothing held, given up on or busy".
func TestServeWiresScalerSkipSetsFailClosed(t *testing.T) {
	serve, err := os.ReadFile("cmd_serve.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, wire := range []string{
		`Held:\s+scale\.HeldFrom\(selfHealStore\),`,
		`CircuitOpen:\s+scale\.CircuitOpenFrom\(selfHealStore\),`,
		`SelfHealBusy:\s+scale\.SelfHealBusyFrom\(selfHealStore\),`,
		`BusyApps:\s+scale\.BusyAppsFrom\(selfHealStore\),`,
	} {
		if n := len(regexp.MustCompile(wire).FindAll(serve, -1)); n != 1 {
			t.Errorf("cmd_serve.go matches %s %d times, want once", wire, n)
		}
	}
}

// Self-healing's removals of copies by id reach the scaler, which then removes no copy by id on a view taken before
// them: the server's removal noter is the scaler's NoteRemoval, set once the scaler exists.
func TestServeWiresSelfHealRemovalsToTheScaler(t *testing.T) {
	serve, err := os.ReadFile("cmd_serve.go")
	if err != nil {
		t.Fatal(err)
	}
	wire := regexp.MustCompile(`(?m)^\s*srv\.SetRemovalNoter\(scaler\.NoteRemoval\)`)
	if n := len(wire.FindAllIndex(serve, -1)); n != 1 {
		t.Fatalf("cmd_serve.go wires srv.SetRemovalNoter(scaler.NoteRemoval) %d times, want once", n)
	}
	if at, built := wire.FindIndex(serve)[0], regexp.MustCompile(`scaler := scale\.New\(`).FindIndex(serve); built == nil || at < built[0] {
		t.Fatal("the removal noter is set before the scaler is built")
	}
}
