package ops

import "testing"

// ValidateSetInput is Set's check without the write: the same verdict and the same text for every input,
// so a caller can refuse before it stores anything else.
func TestValidateSetInputMatchesSet(t *testing.T) {
	str := func(s string) *string { return &s }
	cases := map[string]struct {
		in   SetInput
		want string // "" = accepted
	}{
		"good":                 {SetInput{Enabled: true, BaseURL: "http://web:8080", BasePath: "/ops/", SecretHeader: "X-Ops-Secret", NewSecret: str("0123456789abcdef")}, ""},
		"disabled, no url":     {SetInput{}, ""},
		"clear secret":         {SetInput{NewSecret: str("")}, ""},
		"bad url when enabled": {SetInput{Enabled: true, BaseURL: "http://localhost:8080"}, "base URL must not be loopback; point it at the app's container endpoint (a service name or private IP)"},
		"bad mode":             {SetInput{OpsMode: "full"}, "ops_mode must be auto, rich, or basic"},
		"bad base path":        {SetInput{BasePath: "ops"}, "base_path must be a relative path like /ops"},
		"bad header":           {SetInput{SecretHeader: "X Ops"}, "secret header name must match [A-Za-z0-9-], 1-64 chars (e.g. X-Ops-Secret)"},
		"short secret":         {SetInput{NewSecret: str("short")}, "shared secret must be at least 16 characters"},
		// The first problem in Set's order wins.
		"bad url and secret": {SetInput{Enabled: true, BaseURL: "ftp://web", NewSecret: str("short")}, "base URL must be http:// or https://"},
	}
	cs := NewConfigStore(newTestDB(t), newCipher(t))
	for name, tc := range cases {
		err := ValidateSetInput(tc.in)
		got := ""
		if err != nil {
			got = err.Error()
		}
		if got != tc.want {
			t.Errorf("%s: ValidateSetInput = %q, want %q", name, got, tc.want)
		}
		serr := cs.Set("shop", tc.in)
		sgot := ""
		if serr != nil {
			sgot = serr.Error()
		}
		if sgot != got {
			t.Errorf("%s: Set = %q, ValidateSetInput = %q: they must agree", name, sgot, got)
		}
	}
}
