package builder

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

// allocated is how many bytes f allocates (runtime.MemStats.TotalAlloc), and how long it takes.
func allocated(f func()) (uint64, time.Duration) {
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	start := time.Now()
	f()
	took := time.Since(start)
	runtime.ReadMemStats(&m1)
	return m1.TotalAlloc - m0.TotalAlloc, took
}

// A .dockerignore is read only up to the limits: past the pattern count, a pattern's length or the bytes of all
// patterns, reading stops before anything is compiled, and the file is a limit error (not one Docker gives).
func TestDockerignoreLimitsStopReading(t *testing.T) {
	for name, c := range map[string]struct {
		ignore, why string
	}{
		"patterns":         {strings.Repeat("x\n", maxIgnorePatterns+1), "it has more than 1000 patterns"},
		"wildcards":        {strings.Repeat("*\n", 1<<19), "it has more than 1000 patterns"},
		"a long pattern":   {"a/" + strings.Repeat("*", maxIgnorePatternLen) + "\n", "a pattern is longer than 1024 bytes"},
		"all the patterns": {strings.Repeat(strings.Repeat("a*", 500)+"\n", 70), "its patterns come to more than 65536 bytes"},
		"a Unicode class":  {"a\\pLb\n", unicodeClassWhy},
		"its negation":     {"x\n\\PL\n", unicodeClassWhy},
		"in brackets":      {"[\\pN]*\n", unicodeClassWhy},
		"in an exception":  {"!\\pC\n", unicodeClassWhy},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parseDockerignore([]byte(c.ignore))
			var le *ignoreLimitError
			if !errors.As(err, &le) || le.why != c.why {
				t.Fatalf("err = %v, want the limit %q", err, c.why)
			}
		})
	}
	// At the limits the file is read.
	for name, ignore := range map[string]string{
		"1000 patterns":        strings.Repeat("x\n", maxIgnorePatterns),
		"a 1024-byte pattern":  strings.Repeat("a", maxIgnorePatternLen) + "\n",
		"64 KiB of patterns":   strings.Repeat(strings.Repeat("a", 1023)+"*\n", 64),
		"comments don't count": strings.Repeat("#"+strings.Repeat("x", 2000)+"\n", 2000) + "x\n",
		"blank lines too":      strings.Repeat("\n  \n", 5000) + "x\n",
		"other escapes":        "\\d\\w\\s\\x41\\b\\Q\n[[:alpha:]]\n[^\\d]\n",
		"an escaped backslash": "\\\\pL\n",
		"p and P":              "p\nP\npL\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseDockerignore([]byte(ignore)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A 1 MiB .dockerignore of `*` lines (the most a commit's file can be) cost ~900 MB before the limits; a few huge
// patterns did the same, and 64 KiB of \pL (each a class of ~650 ranges) ~640 MB. Now the most is 64 KiB of
// patterns without a Unicode class, ~40 MB allocated while compiling them (~10 MB kept), and reading stops early
// past a limit. Memory only: how long it takes depends on the machine.
func TestDockerignoreResourceBound(t *testing.T) {
	const mib = 1 << 20
	files := []string{".env", "public/db.sql"}
	for name, ignore := range map[string]string{
		"1 MiB of *":           strings.Repeat("*\n", mib/2),
		"1 MiB of ?":           strings.Repeat("?\n", mib/2),
		"1 MiB of a*":          strings.Repeat("a*\n", mib/3),
		"1 MiB of escapes":     strings.Repeat("\\a\n", mib/3),
		"huge patterns":        strings.Repeat("*"+strings.Repeat("a*", 30000)+"\n", 16),
		"1000 1 KiB patterns":  strings.Repeat(strings.Repeat("*a", 511)+"\n", 1000),
		"64 1 KiB patterns":    strings.Repeat(strings.Repeat("*a", 511)+"*\n", 64),
		"64 KiB of short ones": strings.Repeat(strings.Repeat("a*", 32)+"\n", 1000),
		"64 KiB of \\pL":       strings.Repeat(strings.Repeat("\\pL", 341)+"\n", 64),
		"64 KiB of \\PL":       strings.Repeat(strings.Repeat("\\PL", 341)+"\n", 64),
		"64 KiB of [\\pL]":     strings.Repeat(strings.Repeat("[\\pL]", 204)+"\n", 64),
		"1000 short \\pL":      strings.Repeat(strings.Repeat("\\pL", 21)+"\n", 1000),
	} {
		t.Run(name, func(t *testing.T) {
			var got []string
			var why string
			var err error
			n, took := allocated(func() {
				got, why, err = exposedFiles(t, context.Background(), "", files, []byte(ignore), (&blobs{}).read)
			})
			t.Logf("%d KiB allocated in %v (%q)", n>>10, took, why)
			if n > 64*mib {
				t.Errorf("allocated %d MiB in %v", n>>20, took)
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, files) && why == "" {
				t.Errorf("exposed %q, unchecked %q", got, why)
			}
		})
	}
}

// What a file-name list can make the matcher do is bounded too: 5000 candidates in directories of their own,
// each 800 levels deep, against 1000 patterns, used to cache a result per directory (GBs) and run for minutes.
func TestDockerignoreWalkBound(t *testing.T) {
	defer func(d time.Duration) { ignoreTime = d }(ignoreTime)
	ignoreTime = time.Hour // the cache limit, not the time limit
	var pats []string
	for i := 0; i < 999; i++ {
		pats = append(pats, fmt.Sprintf("x%d", i))
	}
	pats = append(pats, "**/a*b*c*d*e*f*g*h*/**")
	deep := strings.Repeat("aaaaaaaa/", 100)
	var files []string
	for i := 0; i < 5000; i++ {
		files = append(files, fmt.Sprintf("d%d/%s.env", i, deep))
	}
	var got []string
	var why string
	var err error
	n, took := allocated(func() {
		got, why, err = exposedFiles(t, context.Background(), "", files, []byte(strings.Join(pats, "\n")), (&blobs{}).read)
	})
	t.Logf("%d KiB allocated in %v (%q)", n>>10, took, why)
	if err != nil {
		t.Fatal(err)
	}
	if n > 48<<20 {
		t.Errorf("allocated %d MiB in %v", n>>20, took)
	}
	if why != "applying it to the repository's files takes too much work" || len(got) != len(files) {
		t.Errorf("unchecked %q with %d of %d files listed", why, len(got), len(files))
	}
}

// A pattern within the limits can still take ~200 ms on a long path (a literal run after a *): applying the file
// stops at the time limit, between two patterns, not after all of them.
func TestDockerignoreTimeLimit(t *testing.T) {
	defer func(d time.Duration) { ignoreTime = d }(ignoreTime)
	ignoreTime = 50 * time.Millisecond
	start := time.Now()
	got, why, err := exposedFiles(t, context.Background(), "", slowFiles(1), []byte(slowIgnore), (&blobs{}).read)
	if err != nil || why != "applying it to the repository's files takes too much work" || len(got) != 1 {
		t.Fatalf("got %q, unchecked %q, err %v", got, why, err)
	}
	// Under maxIgnoreTime on any machine: one more match (~200 ms) past 50 ms.
	if took := time.Since(start); took >= maxIgnoreTime {
		t.Errorf("took %v", took)
	}
}

// slowIgnore against one of slowFiles takes ~13 s on a laptop: 64 matches of ~200 ms.
var slowIgnore = strings.Repeat("*"+strings.Repeat("a", 1021)+"b*\n", 64)

func slowFiles(n int) []string {
	var files []string
	for i := 0; i < n; i++ {
		files = append(files, fmt.Sprintf("%s%d/.env", strings.Repeat("a", 20000), i))
	}
	return files
}

// The real limit: 6 s, inside the deploy's 10 s for the whole check. The fixture is far past it on any machine
// (20 files, ~4 minutes on a laptop); the check gives up near the limit.
func TestDockerignoreTimeBound(t *testing.T) {
	if ignoreTime != 6*time.Second || maxIgnoreTime != 6*time.Second {
		t.Fatalf("time limit %v / %v", ignoreTime, maxIgnoreTime)
	}
	start := time.Now()
	got, why, err := exposedFiles(t, context.Background(), "", slowFiles(20), []byte(slowIgnore), (&blobs{}).read)
	took := time.Since(start)
	if err != nil || why != "applying it to the repository's files takes too much work" || len(got) != 20 {
		t.Fatalf("got %d, unchecked %q, err %v", len(got), why, err)
	}
	if took < maxIgnoreTime || took > maxIgnoreTime+20*time.Second {
		t.Errorf("took %v", took)
	}
}

// Past the deadline every path is errIgnoreWork, with only plain patterns too.
func TestDockerignorePastTheDeadline(t *testing.T) {
	d, err := parseDockerignore([]byte("a\nb/**\n**/c\n"))
	if err != nil {
		t.Fatal(err)
	}
	if ex, err := d.excluded("x/y/.env"); err != nil || ex {
		t.Fatalf("before the deadline: %v %v", ex, err)
	}
	d.deadline = time.Now().Add(-time.Second)
	for _, p := range []string{".env", "x/y/.env", "z/.env"} {
		if _, err := d.excluded(p); err != errIgnoreWork {
			t.Errorf("%s: %v", p, err)
		}
	}
}

// A real-sized .dockerignore against a real-sized tree is checked, well inside the limits (but for time, which
// depends on the machine and is lifted here: ~0.3 s of CPU).
func TestDockerignoreLimitsLeaveRealFilesAlone(t *testing.T) {
	defer func(d time.Duration) { ignoreTime = d }(ignoreTime)
	ignoreTime = time.Hour
	var pats []string
	for i := 0; i < 200; i++ {
		pats = append(pats, fmt.Sprintf("packages/pkg%03d/**/*.log", i), fmt.Sprintf("!packages/pkg%03d/secrets/.env", i), fmt.Sprintf("**/tmp%d*", i))
	}
	pats = append(pats, "**/*.sql", "!db/migrations/*.sql", "packages/*/secrets")
	var files []string
	for i := 0; i < 200; i++ {
		files = append(files, fmt.Sprintf("packages/pkg%03d/src/config/.env", i), fmt.Sprintf("packages/pkg%03d/secrets/.env", i), fmt.Sprintf("packages/pkg%03d/secrets/db.sql", i))
	}
	for i := 0; i < 500; i++ {
		files = append(files, fmt.Sprintf("db/migrations/%04d_change.sql", i), fmt.Sprintf("backups/%04d.sql", i))
	}
	got, why, err := exposedFiles(t, context.Background(), "", files, []byte(strings.Join(pats, "\n")), (&blobs{}).read)
	if err != nil || why != "" {
		t.Fatalf("unchecked %q, err %v", why, err)
	}
	if len(got) != 700 || got[0] != "db/migrations/0000_change.sql" || got[len(got)-1] != "packages/pkg199/src/config/.env" {
		t.Errorf("%d exposed (%q … %q), want the 200 .env files outside secrets and the 500 migrations", len(got), got[0], got[len(got)-1])
	}
}

// What Docker refuses is still an error, not a limit: the build fails on it, so there is nothing to warn about.
func TestDockerignoreLimitsAreNotDockerErrors(t *testing.T) {
	if _, err := parseDockerignore([]byte(strings.Repeat("a", 70<<10) + "\n")); !errors.Is(err, bufio.ErrTooLong) {
		t.Errorf("a line over 64 KiB: %v", err)
	}
	if _, err := parseDockerignore([]byte("!\n")); !errors.Is(err, errBadIgnorePattern) {
		t.Errorf("a lone exclamation mark: %v", err)
	}
}

func FuzzDockerignore(f *testing.F) {
	for _, s := range []string{"*\n", "!a\n", "**/a*b\n", ".env\n!.env.x\n", "public\n!public/a/**\n", "[\n", "\\q\n", "a/**/b\n",
		strings.Repeat("*\n", 1200), "\xef\xbb\xbf#x\n  !  b  \n", "a\r\nb\\\n"} {
		f.Add([]byte(s))
	}
	files := []string{".env", "a/.env", "public/a/x.sql", "public/b/c/d.sql", "a b/k.pem", "[x]/.env", strings.Repeat("d/", 300) + "x.sql"}
	f.Fuzz(func(t *testing.T, ignore []byte) {
		d, err := parseDockerignore(ignore)
		if err == nil {
			total := 0
			for _, p := range d.patterns {
				total += len(p.cleaned)
			}
			if len(d.patterns) > maxIgnorePatterns || total > maxIgnoreBytes {
				t.Fatalf("%d patterns, %d bytes", len(d.patterns), total)
			}
		}
		got, why, err := exposedFiles(t, context.Background(), "", files, ignore, (&blobs{m: map[string]string{"a b/k.pem": pemKey}}).read)
		if err != nil {
			return
		}
		if why != "" && len(got) != len(files) {
			t.Fatalf("unchecked (%s) but %d of %d listed", why, len(got), len(files))
		}
	})
}
