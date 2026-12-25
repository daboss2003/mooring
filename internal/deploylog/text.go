package deploylog

import (
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const ellipsis = "…"

// oneLine is s as one line of the file: every '\r' and '\n' becomes a space, so one call to Line is one line,
// and every other control character (C0 but tab, DEL, C1 as a UTF-8 character or as a lone byte) becomes '?'.
// Build output is the repository's: an escape sequence written as it is would reach the terminal of whoever
// prints the log. Other bytes, UTF-8 or not, stay as written.
func oneLine(s string) string {
	clean := true
	for i := 0; i < len(s) && clean; i++ {
		c := s[i]
		clean = (c >= 0x20 || c == '\t') && c != 0x7f && (c < 0x80 || c > 0x9f) && c != 0xc2
	}
	if clean {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == '\r' || c == '\n':
			b.WriteByte(' ')
			i++
		case c < 0x20 && c != '\t' || c == 0x7f:
			b.WriteByte('?')
			i++
		case c < utf8.RuneSelf:
			b.WriteByte(c)
			i++
		default:
			r, n := utf8.DecodeRuneInString(s[i:])
			if r >= 0x80 && r <= 0x9f || r == utf8.RuneError && n == 1 && c <= 0x9f {
				b.WriteByte('?')
			} else {
				b.WriteString(s[i : i+n])
			}
			i += n
		}
	}
	return b.String()
}

// cutLine is s cut to at most max bytes, ending in "…" when it was cut. The cut moves back to the start
// of a character (at most utf8.UTFMax-1 bytes, so bytes that are not UTF-8 are cut where they are).
func cutLine(s string, max int) string {
	if len(s) <= max {
		return s
	}
	n := max
	for i := 0; i < utf8.UTFMax-1 && n > 0 && !utf8.RuneStart(s[n]); i++ {
		n--
	}
	return s[:n] + ellipsis
}

// header is the first line of a log:
// deploy <app> @ <commit> (<source>, by <actor>[, rollback][, all at once]), started <time>; ", rollback" only
// when the source doesn't say so.
func header(m Meta) string {
	var b strings.Builder
	b.WriteString("deploy ")
	b.WriteString(m.App)
	if m.Commit != "" {
		commit := m.Commit
		if len(commit) > 12 {
			commit = strings.TrimSuffix(cutLine(commit, 12), ellipsis)
		}
		b.WriteString(" @ ")
		b.WriteString(commit)
	}
	b.WriteString(" (")
	b.WriteString(m.Source)
	b.WriteString(", by ")
	b.WriteString(m.Actor)
	if m.Rollback && m.Source != "rollback" { // a rollback from the dashboard is its source already
		b.WriteString(", rollback")
	}
	if m.AtOnce {
		b.WriteString(", all at once")
	}
	b.WriteString("), started ")
	b.WriteString(m.Started.UTC().Format(time.RFC3339))
	return oneLine(b.String())
}

// LeftOutLine is the line a log holds where n lines were left out: "… n lines left out …".
func LeftOutLine(n int) string { return leftOutLine(n) }

// leftOutLine stands where the lines between the head and the kept tail were.
func leftOutLine(n int) string {
	if n == 1 {
		return ellipsis + " 1 line left out " + ellipsis
	}
	return ellipsis + " " + strconv.Itoa(n) + " lines left out " + ellipsis
}

// resultLine is the last line of a finished log. errLine is the failure (OutcomeFailed), one line, masked.
func resultLine(outcome, errLine string, now time.Time, took time.Duration) string {
	var what string
	switch outcome {
	case OutcomeOK:
		what = "deployed"
	case OutcomeProblems:
		what = "deployed with problems"
	default:
		what = "failed"
		if errLine != "" {
			what += ": " + errLine
		}
	}
	// Intentional: a clock stepped back during the deploy reads as no time, not as a negative one.
	took = max(took, 0)
	return "result: " + what + ", finished " + now.UTC().Format(time.RFC3339) + " after " + took.Round(time.Second).String()
}
