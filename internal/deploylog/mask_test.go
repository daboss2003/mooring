package deploylog

import (
	"net/url"
	"strings"
	"testing"
)

func TestNewMasker(t *testing.T) {
	const spaced = "p@ss word/x1"
	// A multi-line value (a key file): each line is masked on its own, wherever it shows up.
	pemLike := "-----BEGIN TEST BLOCK-----\r\nAAAABBBBCCCCDDDD\r\nEEEEFFFFGGGG\r\n-----END TEST BLOCK-----"
	secrets := []string{"s3cretValue!", spaced, "abc12", pemLike, "overlap", "overlapLONGER", ""}
	mask := NewMasker(secrets, nil)
	for _, c := range []struct {
		name, in, want string
	}{
		{"raw", "token s3cretValue! end", "token [redacted] end"},
		{"twice", "s3cretValue!s3cretValue!", "[redacted][redacted]"},
		{"raw with space", "pw " + spaced + ".", "pw [redacted]."},
		{"query escaped", "GET /x?pw=" + url.QueryEscape(spaced) + "&a=1", "GET /x?pw=[redacted]&a=1"},
		{"path escaped", "GET /u/" + url.PathEscape(spaced) + "/x", "GET /u/[redacted]/x"},
		{"key line", "  AAAABBBBCCCCDDDD", "  [redacted]"},
		{"other key line", "EEEEFFFFGGGG trailing", "[redacted] trailing"},
		{"begin line", "-----BEGIN TEST BLOCK-----", "[redacted]"},
		{"shorter than MinSecretLen untouched", "x abc12 y", "x abc12 y"},
		{"longest first", "overlapLONGER and overlap", "[redacted] and [redacted]"},
		{"nothing secret", "Step 3/9 : RUN npm ci", "Step 3/9 : RUN npm ci"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := mask(c.in); got != c.want {
				t.Errorf("mask(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
	if url.QueryEscape(spaced) == spaced || url.PathEscape(spaced) == spaced || url.QueryEscape(spaced) == url.PathEscape(spaced) {
		t.Fatal("the fixture must differ in both escaped forms")
	}

	t.Run("text after the values", func(t *testing.T) {
		var saw string
		m := NewMasker([]string{"s3cretValue!"}, func(s string) string { saw = s; return strings.ToUpper(s) })
		if got := m("a s3cretValue! b"); got != "A [REDACTED] B" {
			t.Errorf("got %q", got)
		}
		if saw != "a [redacted] b" {
			t.Errorf("text saw %q, want the values already masked", saw)
		}
	})
	t.Run("nothing to mask", func(t *testing.T) {
		for _, secrets := range [][]string{nil, {"abc"}, {"", "12345"}, {"        "}} {
			m := NewMasker(secrets, nil)
			for _, in := range []string{"", "plain line", "a        b 12345 abc"} {
				if got := m(in); got != in {
					t.Errorf("NewMasker(%q)(%q) = %q, want it unchanged", secrets, in, got)
				}
			}
		}
	})
}

func TestLogMasks(t *testing.T) {
	s := newTestStore(t)
	mask := NewMasker([]string{"s3cretValue!"}, nil)
	l := mustBegin(t, s, testMeta("shop"), mask, t0)
	l.Line("login with s3cretValue!")
	l.Line("encoded " + url.QueryEscape("s3cretValue!"))
	mustFinish(t, l, OutcomeFailed, "auth s3cretValue! rejected", t0)
	text := content(t, s, "shop", 1)
	if strings.Contains(text, "s3cretValue") {
		t.Fatalf("secret in the log:\n%s", text)
	}
	got := fileLines(text)
	if got[1] != "login with [redacted]" || got[2] != "encoded [redacted]" {
		t.Errorf("lines %q", got[1:3])
	}
	if !strings.HasPrefix(got[3], "result: failed: auth [redacted] rejected, finished ") {
		t.Errorf("result %q", got[3])
	}
	list, _ := s.List("shop")
	if list[0].Error != "auth [redacted] rejected" {
		t.Errorf("sidecar error %q", list[0].Error)
	}
}
