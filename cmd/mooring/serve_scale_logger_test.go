package main

import (
	"bytes"
	"os"
	"regexp"
	"testing"
)

// The scaling store's warnings (HasEdgeMetric's "the scaling policies can't be read") go to serve's logger, whose
// WARN lines reach the Activity tab, not to slog's default logger. The logger is set after serve's logger is
// wrapped for Activity, and before the store is used anywhere.
func TestServeWiresTheScalingStoreLogger(t *testing.T) {
	serve, err := os.ReadFile("cmd_serve.go")
	if err != nil {
		t.Fatal(err)
	}
	const call = "scalingStore.SetLogger(log)"
	if n := len(regexp.MustCompile(`(?m)^\s*`+regexp.QuoteMeta(call)+`\s*$`).FindAllIndex(serve, -1)); n != 1 || bytes.Count(serve, []byte(call)) != 1 {
		t.Fatalf("cmd_serve.go wires %s on its own line %d times, want once", call, n)
	}
	at := bytes.Index(serve, []byte(call))
	const built = "scalingStore := scale.NewStore(db)"
	b := bytes.Index(serve, []byte(built))
	if b < 0 {
		t.Fatalf("cmd_serve.go no longer has %s", built)
	}
	if first := bytes.Index(serve[b+len(built):], []byte("scalingStore")); first < 0 || b+len(built)+first != at {
		t.Fatal("the scaling store is used before its logger is set")
	}
	activity := regexp.MustCompile(`log = slog\.New\(eventlog\.NewHandler\(`).FindIndex(serve)
	if activity == nil || at < activity[0] {
		t.Fatal("the scaling store's logger is set before serve's logger reaches Activity")
	}
}
