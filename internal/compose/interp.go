// Package compose is the §5.6 allowlist validator — the ONE chokepoint every
// compose document passes before it can reach `docker compose` (plan §5.6). It
// parses the document, resolves ${VAR}/.env interpolation per value (validating
// before interpolation is a known bypass; interpolating the TEXT before parsing lets
// a value rewrite the document), then allows only the keys and forms Mooring's
// generator writes, confines every bind mount under the app's run_dir and away from
// Mooring's own files there, refuses bind sources inside one another, explicit YAML
// tags and duplicate keys, and refuses a variable in any value it judges.
package compose

import (
	"bufio"
	"math"
	"os"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Env is a name→value map used for ${VAR} resolution. It is built from the app's
// .env file (and, later, the encrypted env store) — NEVER from Mooring's own
// process environment, so Mooring secrets can't leak into a compose render.
type Env map[string]string

// ParseEnvFile parses KEY=VALUE lines (a .env file). Blank lines and #comments
// are skipped; values are taken literally (no nested interpolation), matching
// docker compose's .env handling closely enough for validation.
func ParseEnvFile(data []byte) Env {
	env := Env{}
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "export ") {
			line = strings.TrimSpace(line[len("export "):])
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		val := line[eq+1:]
		// strip matching surrounding quotes
		if len(val) >= 2 && (val[0] == '"' && val[len(val)-1] == '"' || val[0] == '\'' && val[len(val)-1] == '\'') {
			val = val[1 : len(val)-1]
		}
		env[key] = val
	}
	return env
}

// Get is env's value of name, and whether it is set: the lookup Interpolate uses.
func (e Env) Get(name string) (string, bool) {
	v, ok := e[name]
	return v, ok
}

// Interpolate resolves docker-compose-style ${VAR} references in one string (plan §5.6
// step 1). The validator calls it per parsed value scalar, never on a whole YAML text:
// substituting into text would let a value add structure. Supported forms: $VAR, ${VAR}, ${VAR:-def},
// ${VAR-def}, ${VAR:?msg}, ${VAR?msg}; $$ is a literal $. An unset variable with
// no default resolves to "" (compose's default), which the validator then sees.
func Interpolate(raw string, env Env) string {
	var b strings.Builder
	b.Grow(len(raw))
	expand(raw, env.Get, func(p string) bool { b.WriteString(p); return true })
	return b.String()
}

// InterpolateLimit is Interpolate with its result bounded and its variables looked up by lookup. The
// length of the result is worked out first, from the lengths of its pieces; when it is more than max
// bytes nothing is built and ok is false, so a string whose variables would fill gigabytes costs no
// more than reading it once. lookup is called again for each variable while the result is built, and
// must answer the same both times.
func InterpolateLimit(raw string, lookup func(name string) (string, bool), max int) (string, bool) {
	n := 0
	if !expand(raw, lookup, func(p string) bool { n += len(p); return n <= max }) {
		return "", false
	}
	var b strings.Builder
	b.Grow(n)
	expand(raw, lookup, func(p string) bool { b.WriteString(p); return true })
	return b.String(), true
}

// expand reads raw as Interpolate's grammar does and hands the pieces of the result to emit, in order:
// runs of raw's own text and the value each variable reference resolves to. It stops, returning false,
// as soon as emit returns false.
func expand(raw string, lookup func(string) (string, bool), emit func(piece string) bool) bool {
	lit := 0         // start of the literal text not emitted yet
	noClose := false // a search found no '}' after some '${': none follows any later one either
	for i := 0; i < len(raw); i++ {
		if raw[i] != '$' || i+1 == len(raw) {
			continue
		}
		switch c := raw[i+1]; {
		case c == '$': // $$ → one literal $
			if !emit(raw[lit : i+1]) {
				return false
			}
			i++
			lit = i + 1
		case c == '{':
			if noClose {
				continue // unterminated, as the search that set noClose found
			}
			end := strings.IndexByte(raw[i+2:], '}')
			if end < 0 {
				// Without this, each later '${' would search to the end again: a line of 1 MiB of '${' would
				// cost 2^39 byte reads.
				noClose = true
				continue // unterminated: the $ stays literal text
			}
			if !emit(raw[lit:i]) || !emit(resolveExpr(raw[i+2:i+2+end], lookup)) {
				return false
			}
			i += 2 + end
			lit = i + 1
		case isNameStart(c): // $VAR (bare): a [A-Za-z_][A-Za-z0-9_]* run
			k := i + 2
			for k < len(raw) && isNameChar(raw[k]) {
				k++
			}
			v, _ := lookup(raw[i+1 : k])
			if !emit(raw[lit:i]) || !emit(v) {
				return false
			}
			i = k - 1
			lit = k
		}
	}
	return emit(raw[lit:])
}

func resolveExpr(expr string, lookup func(string) (string, bool)) string {
	// ${VAR}, ${VAR:-def}, ${VAR-def}, ${VAR:?msg}, ${VAR?msg}
	name := expr
	op, arg := "", ""
	for idx := 0; idx < len(expr); idx++ {
		if expr[idx] == ':' || expr[idx] == '-' || expr[idx] == '?' || expr[idx] == '+' {
			name = expr[:idx]
			rest := expr[idx:]
			if len(rest) >= 2 && rest[0] == ':' {
				op = rest[:2]
				arg = rest[2:]
			} else {
				op = rest[:1]
				arg = rest[1:]
			}
			break
		}
	}
	val, set := lookup(name)
	switch op {
	case ":-", "-": // default if unset (":-" also if empty)
		if !set || (op == ":-" && val == "") {
			return arg
		}
		return val
	case ":+", "+": // alternate value if set
		if set && (op == "+" || val != "") {
			return arg
		}
		return ""
	default: // "", "?", ":?" → just the value (a required-but-missing var resolves to "")
		return val
	}
}

func isNameStart(c byte) bool {
	return c == '_' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}

func isNameChar(c byte) bool { return isNameStart(c) || c >= '0' && c <= '9' }

// docker compose's reading of an env file, bounded.
//
// docker compose reads an env file with its own grammar (compose-go's dotenv parser; v2.16.1 in Compose
// v5.6), not ParseEnvFile's: `KEY: value` lines, values in quotes that run over several lines, escapes in
// double quotes, `KEY` alone (a copy of a variable it already has), defaults holding variables of their own
// (`${A:-${B}}`). Each time it reads the file it fills in each value once, as it reads it, from its process
// environment first and then the values read before it; a reference inserts the whole value it names, never
// read again. A few hundred bytes of lines that each name the line before twice thus come to gigabytes in
// compose's process, and so do references to a large value defined after them, which compose's second read
// of the file finds (DotEnvBound). DotEnvBound works out how large compose's values can be without building
// any.

// DotEnvExcess is DotEnvBound's refusal: the value that passes a bound, as docker compose names it.
type DotEnvExcess struct {
	Key   string // "" for a value compose reads with no name before it, and whenever Other or Comments is set
	Total bool   // all the values together, up to and with Key's, pass the total bound
	Work  bool   // the work of filling in the values, up to and with Key's, passes MaxRescan or MaxRecopy
	// Other: only a reading other than docker compose's own passes the bound (the file read line by line, or
	// past a line compose refuses). No key is named: such a reading can take a line inside a value, such as
	// one of a certificate's, for a KEY= line.
	Other bool
	// Comments: more than MaxDotEnvCommentRun comment lines follow one another where compose looks for the next
	// value (only blank lines between them). No key is named.
	Comments bool
}

// MaxDotEnvCommentRun bounds the comment lines in a row DotEnvBound accepts where docker compose looks for the
// next value of an env file, blank lines between them not counted. compose-go (v2.16.1, getStatementStart)
// skips each such line with one more nested call of itself: 1 MiB of "#\n" lines took 136 to 147 MB of
// compose's memory per call (Compose v5.6, Apple M1), 16384 of them about 3 MB more than a file without any.
const MaxDotEnvCommentRun = 1 << 14

// DotEnvBound returns an upper bound on the length of each value docker compose can make of the env file
// data, by name, and the first value whose bound is over maxValue, takes the values together over
// maxTotal, or takes the work of filling them in over MaxRescan or MaxRecopy (refWork, dollarWork, and the
// escapes of double-quoted values, RescanPerDollar) (nil when none does). A file with more than
// MaxDotEnvCommentRun comment lines in a row is refused before any value is bounded (DotEnvExcess.Comments).
// outside bounds a value of compose's own process environment.
//
// The bound holds for each reading of the file below, and for the larger of the two wherever they differ:
//   - compose's: its statements, keys, quotes and double-quote escapes as compose-go reads them. Where compose
//     refuses a line (a key with a space or a character no key has, an unterminated quote), it stops reading;
//     the reading here goes on at the next line instead, which can only add to the bound.
//   - lines: each line starting with KEY= or KEY: (after `export`) is a value, and every other line that isn't
//     blank or a comment belongs to the value before it, quotes or not — the reading of a parser that
//     doesn't know multi-line values or quotes. Two kinds of text that compose's reading, up to its first
//     refused line, takes literally are literal here too: a comment line (`#` its first character after
//     spaces) and a single-quoted value that opens and closes on one line. A single-quoted value over
//     several lines counts as text that can hold references: its inner lines are values of their own to a
//     line reader.
//
// In both, a value's length is at most its text's plus, for each '$' in it that starts a reference (`$NAME`,
// `${NAME…`, defaults included; `$$` is a literal), the bound of the value it names: the largest of outside,
// of every value read before it under that name, and of every value the file gives that name anywhere, before
// or after the reference. compose reads the file twice per load: first with its own process environment, then
// with every value of the first read added to it (compose-go v2.16.1's WithDotEnv is GetEnvFromFile, then
// Merge into the environment, which adds each name the environment lacks; Compose v5.6 runs it twice), and a
// reference looks the environment up before the values read so far: in the second read it finds the first
// read's value of a name wherever the file defines it. Three lines of 254 `$B` before `B: ` and 1 MB of text
// fill in to 1 MB in the first read and 792 MB in the second (1.78 GB of compose's memory). A single-quoted
// value is taken literally, as compose takes it, under compose's reading only.
func DotEnvBound(data []byte, outside, maxValue, maxTotal int) (map[string]int, *DotEnvExcess) {
	src := strings.TrimPrefix(string(data), "\uFEFF")
	sizes := map[string]int{}
	stmts, literal, comments := composeDotEnvRead(src)
	if comments > MaxDotEnvCommentRun {
		return nil, &DotEnvExcess{Comments: true}
	}
	for reading, stmts := range [][]dotEnvStmt{stmts, lineDotEnvStatements(maskLiteral(src, literal))} {
		var feed map[string]int
		// Intentional: three passes, each fed every bound of the one before (not only those of the names read
		// before a reference): compose's second read finds the first read's values (see above), and a read after
		// that would find the same environment again. The third pass, fed the second's bounds, can only add to
		// the bound, for one more pass over at most 1 MiB.
		for pass := 0; pass < 3; pass++ {
			names, ex := boundDotEnv(stmts, outside, feed, maxValue, maxTotal)
			if ex != nil {
				if reading > 0 {
					ex = &DotEnvExcess{Total: ex.Total, Work: ex.Work, Other: true}
				}
				return nil, ex
			}
			feed = names
			for k, n := range names {
				sizes[k] = max(sizes[k], n)
			}
		}
	}
	return sizes, nil
}

// The kinds of a dotEnvStmt.
const (
	stmtExpanded  = iota // compose fills in its variables (unquoted, double-quoted)
	stmtLiteral          // taken as written (single-quoted)
	stmtInherited        // KEY alone: a copy of the variable of that name compose already has
)

// dotEnvStmt is one value of an env file: its key and the text compose fills in.
type dotEnvStmt struct {
	key, text string
	kind      int
	// unnamed: read past a line compose refuses, so key may be text of a value (see DotEnvExcess.Other).
	unnamed bool
	// escapes: the escapes compose rewrote in a double-quoted value (dotEnvEscapes), each a call of its own.
	escapes int
}

// boundDotEnv bounds stmts in order (see DotEnvBound): the bound of each name, the largest of its values.
// feed holds the bounds of the COMPOSE_ values compose's process environment can hold.
func boundDotEnv(stmts []dotEnvStmt, outside int, feed map[string]int, maxValue, maxTotal int) (map[string]int, *DotEnvExcess) {
	names := map[string]int{}
	ref := func(name string) int {
		return max(outside, names[name], feed[name])
	}
	total, rescan, recopy := 0, 0, 0
	for _, st := range stmts {
		var n int
		switch st.kind {
		case stmtInherited:
			n = ref(st.key)
		case stmtLiteral:
			n = len(st.text)
		default:
			n = refBound(st.text, ref, maxValue)
			r1, r2 := refWork(st.text, ref, MaxRescan-rescan, MaxRecopy-recopy)
			rescan, recopy = rescan+r1, recopy+r2
			if rescan <= MaxRescan {
				rescan += dollarWork(st.text, MaxRescan-rescan)
			}
			if rescan <= MaxRescan {
				rescan += min(st.escapes, MaxRescan/RescanPerDollar+1) * RescanPerDollar
			}
		}
		excess := func(ex DotEnvExcess) *DotEnvExcess {
			if st.unnamed {
				ex.Other = true
			} else {
				ex.Key = st.key
			}
			return &ex
		}
		if n > maxValue {
			return nil, excess(DotEnvExcess{})
		}
		if total += n; total > maxTotal {
			return nil, excess(DotEnvExcess{Total: true})
		}
		if rescan > MaxRescan || recopy > MaxRecopy {
			return nil, excess(DotEnvExcess{Work: true})
		}
		names[st.key] = max(names[st.key], n)
	}
	return names, nil
}

// MaxRescan and MaxRecopy bound the work docker compose does to fill in the variables of one env file (each
// reading of it, DotEnvBound) and of one compose document (the validator, InterpolationWithin), beside the
// lengths the other bounds count (refWork). compose's template reads a reference with a default, an
// alternative or a check — `${NAME:-…}`, `${NAME-…}`, `${NAME:+…}`, `${NAME+…}`, `${NAME:?…}`, `${NAME?…}` —
// with a pattern whose `(.*)` runs to the last '}' of its line, fills in the text after the reference's own
// '}' again on its own, and copies that result onto the reference's value. Each such reference thus reads
// the rest of its line again (MaxRescan: about 40 ns a byte for a compose file, 150 for an env file, which
// compose reads more than once per call; Apple M1) and copies what that rest fills in to (MaxRecopy: well
// under 1 ns a byte). Neither depends on any length the other bounds count: 4 lines of 180 `${B-}` and
// 260 KB of '}' are a 1 MB env file and 29 s of compose's CPU in every call. Every '$' at which the template
// finds a match costs compose a fixed amount besides, charged to MaxRescan as RescanPerDollar bytes
// (dollarWork).
const (
	MaxRescan = 1 << 20
	MaxRecopy = 64 << 20
)

// RescanPerDollar is what each '$' at which docker compose's template pattern matches — `$$`, `$NAME`, `${` —
// is charged against MaxRescan (dollarWork). compose handles each such match with a call of its own (a
// pattern match again, a lookup, and for a name that isn't set a warning line): measured with Compose v5.6 on
// an Apple M1, per `config -q` call, about 3 µs for `$$` and 11 µs for an unset `$NAME` in an env file (which
// compose reads four times per call), 1 to 2.4 µs in a compose file — 20 to 71 bytes of rescan at 150 ns a
// byte (25 to 60 at 40 ns for a compose file). Without the charge, `A=` and 1 MB of '$' took 1.44 s of
// compose's CPU per call, `A="` and 524,000 `\$` 1.66 s, a compose file of 1 MB of `$$` 0.4 to 0.9 s; with
// it, at most 16384 such '$' fit in the budget, and the largest files of them accepted take 0.08 to 0.14 s.
//
// Each escape compose rewrites in a double-quoted value of an env file (`\0`, `\0NNN`, `\n`, `\\`, `\$` …:
// compose-go's expandEscapes, a call per escape, before any variable is filled in; dotEnvEscapes) is charged
// the same, in compose's reading of the file: `C="` and 1 MB of `\0` took 0.47 s of compose's CPU per call
// uncharged. A `\$` is charged twice, as an escape and as the `$$` it becomes.
const RescanPerDollar = 64

// dollarWork is RescanPerDollar for each '$' of s at which docker compose's template pattern
// (`\$(?i:(\$)|([_a-z][_a-z0-9]*)|{…)`) can start a match: `$$` (one match for the pair), `$` and a name
// (composeNameEnd), and `${`, whatever follows it. A '$' compose reads only inside a match that starts
// earlier (a default, the rest of a line after a reference with an operator) is counted all the same, so the
// count is never less than compose's. It stops counting past limit, returning limit+1.
func dollarWork(s string, limit int) int {
	n := 0
	for i := strings.IndexByte(s, '$'); i >= 0 && i+1 < len(s); {
		match := true
		switch c := s[i+1]; {
		case c == '$':
			i++
		case c == '{':
		default:
			match = composeNameEnd(s, i+1) > i+1
		}
		if match {
			if n = satAdd(n, RescanPerDollar, limit); n > limit {
				return n
			}
		}
		next := strings.IndexByte(s[i+1:], '$')
		if next < 0 {
			break
		}
		i += 1 + next
	}
	return n
}

// refWork is the work docker compose's template does on the value s beyond reading it once (see MaxRescan):
// for each '$' that starts a braced reference with an operator (`${` and a name, then `-`, `+`, `?`, or ':'
// and one of them; `$$` is a literal, as in refBound), rescan counts the bytes from that '$' to the end of
// its line, and recopy refBound of that text: the reference's own value and everything that rest can fill
// in to. A line ends at '\n': the pattern's '.' never matches one, in a compose file's value or an env
// file's. Each sum stops counting past its limit, returning limit+1.
func refWork(s string, size func(name string) int, rescanLimit, recopyLimit int) (rescan, recopy int) {
	if !strings.Contains(s, "${") {
		return 0, 0
	}
	for ls := 0; ls <= len(s) && rescan <= rescanLimit && recopy <= recopyLimit; {
		le := len(s)
		if i := strings.IndexByte(s[ls:], '\n'); i >= 0 {
			le = ls + i
		}
		r1, r2 := lineRefWork(s[ls:le], size, rescanLimit-rescan, recopyLimit-recopy)
		rescan, recopy = rescan+r1, recopy+r2
		ls = le + 1
	}
	return min(rescan, rescanLimit+1), min(recopy, recopyLimit+1)
}

// lineRefWork is refWork for one line, without its '\n'. Two passes, so nothing is kept per reference: the
// first adds up every reference's size, the second charges each braced reference with an operator its rest
// of the line plus the sizes of the references from it on (all of them less those before it).
func lineRefWork(line string, size func(name string) int, rescanLimit, recopyLimit int) (rescan, recopy int) {
	if !strings.Contains(line, "${") {
		return 0, 0
	}
	// Intentional: the sums of sizes are exact (saturated only near overflow), not cut at recopyLimit like the
	// charges: the difference of two sums cut at the same limit could be anything down to 0.
	const sumCap = math.MaxInt / 2
	all := 0
	scanRefs(line, func(_ int, name string, _ bool) bool {
		all = satAdd(all, size(name), sumCap)
		return true
	})
	before := 0
	scanRefs(line, func(at int, name string, op bool) bool {
		n := size(name)
		if op {
			rest := len(line) - at
			rescan += rest
			if all > sumCap {
				recopy = recopyLimit + 1
			} else {
				recopy = satAdd(recopy, satAdd(rest, all-before, recopyLimit), recopyLimit)
			}
		}
		before = satAdd(before, n, sumCap)
		return rescan <= rescanLimit && recopy <= recopyLimit
	})
	return rescan, recopy
}

// scanRefs calls fn for each '$' of s that starts a reference, as refBound finds them: at is the '$', name
// the variable's name (to composeNameEnd), op whether it is a braced reference with an operator. It stops
// when fn returns false.
func scanRefs(s string, fn func(at int, name string, op bool) bool) {
	for i := 0; i < len(s); i++ {
		if s[i] != '$' || i+1 == len(s) {
			continue
		}
		j := i + 1
		braced := false
		switch s[j] {
		case '$':
			i++
			continue
		case '{':
			j++
			braced = true
		}
		k := composeNameEnd(s, j)
		if k == j {
			continue
		}
		op := braced && k < len(s) && (isOperator(s[k]) || s[k] == ':' && k+1 < len(s) && isOperator(s[k+1]))
		if !fn(i, s[j:k], op) {
			return
		}
	}
}

func isOperator(c byte) bool { return c == '-' || c == '+' || c == '?' }

// satAdd is a+b, at most limit+1.
func satAdd(a, b, limit int) int {
	if a > limit-b {
		return limit + 1
	}
	return a + b
}

// refBound is an upper bound on the length of s once docker compose fills in its variables: len(s) plus
// size(name) for each '$' that starts a reference to name (`$name` or `${name`, whatever follows: a default
// or an alternative is text of s, and a variable inside one has a '$' of its own). A `$$` is one literal
// '$'. Every value compose inserts is looked up through one such '$' (its template reads s, and the default
// or the rest of s after a `}`, once each, and never reads an inserted value again), so this is never less
// than compose's result. It stops counting past limit, returning limit+1.
func refBound(s string, size func(name string) int, limit int) int {
	n := min(len(s), limit+1)
	if n <= limit {
		scanRefs(s, func(_ int, name string, _ bool) bool {
			n = satAdd(n, size(name), limit)
			return n <= limit
		})
	}
	return n
}

// composeNameEnd is the end of the variable name docker compose reads at s[i:] (i when there is none): its
// template's `(?i)[_a-z][_a-z0-9]*`. Under (?i) Go's regexp also takes the two letters that fold to an ASCII
// one, U+212A (Kelvin sign, k) and U+017F (long s, s).
func composeNameEnd(s string, i int) int {
	j := i
	for j < len(s) {
		c := s[j]
		switch {
		case c == '_' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z', c >= '0' && c <= '9' && j > i:
			j++
		case strings.HasPrefix(s[j:], "\u212A"):
			j += len("\u212A")
		case strings.HasPrefix(s[j:], "\u017F"):
			j += len("\u017F")
		default:
			return j
		}
	}
	return j
}

// composeDotEnvStatements is the env file src as compose-go's dotenv parser (v2.16.1) reads it, statement by
// statement, except that where compose stops with an error the reading goes on at the next line; the
// statements from there on are unnamed. literal is the byte ranges of src that this reading, before any
// such line, takes literally and that a line reader would take for no more than text (see DotEnvBound): a
// comment line from its '#' to the end of the line, and a single-quoted value that opens and closes on one
// line, its quotes included.
func composeDotEnvStatements(src string) (out []dotEnvStmt, literal [][2]int) {
	out, literal, _ = composeDotEnvRead(src)
	return out, literal
}

// composeDotEnvRead is composeDotEnvStatements, and the most comment lines that follow one another where the
// reading looks for the next statement (blank lines between them not counted): compose-go skips each with a
// nested call (MaxDotEnvCommentRun).
func composeDotEnvRead(src string) (out []dotEnvStmt, literal [][2]int, commentRun int) {
	at := func(s string) int { return len(src) - len(s) } // every string below is a suffix of src
	refused := false
	start := func(s string) string {
		run := 0
		defer func() { commentRun = max(commentRun, run) }()
		return dotEnvStatementStart(s, func(comment string) {
			if !refused {
				run++ // past a line compose refuses, compose reads nothing more
			}
			c := at(comment)
			lineStart := strings.LastIndexByte(src[:c], '\n') + 1
			if refused || strings.TrimLeftFunc(src[lineStart:c], unicode.IsSpace) != "" {
				return // after a value on its line: a line reader can take it for part of that value
			}
			end, _, _ := strings.Cut(comment, "\n")
			literal = append(literal, [2]int{c, c + len(end)})
		})
	}
	for cut := start(src); cut != ""; cut = start(cut) {
		key, left, inherited, ok := dotEnvKey(cut)
		if !ok || strings.Contains(key, " ") {
			// Intentional: compose refuses the file here; reading on can only add to the bound.
			refused = true
			cut = afterLine(cut)
			continue
		}
		if inherited {
			out = append(out, dotEnvStmt{key: key, kind: stmtInherited, unnamed: refused})
			cut = left
			continue
		}
		st, rest, ok := dotEnvValue(left)
		if !ok {
			// An unterminated quote: compose refuses the file. Counted as an unquoted value to the end of the line.
			line, _, _ := strings.Cut(left, "\n")
			out = append(out, dotEnvStmt{key: key, text: line, unnamed: refused})
			refused = true
			cut = afterLine(left)
			continue
		}
		if open, end := at(left), at(rest); st.kind == stmtLiteral && !refused && !strings.Contains(src[open:end], "\n") {
			literal = append(literal, [2]int{open, end})
		}
		st.key, st.unnamed = key, refused
		out = append(out, st)
		cut = rest
	}
	return out, literal, commentRun
}

// maskLiteral is src with every '$' inside the literal ranges replaced by '_' (same length, no reference
// starts there any more): the text the line reading of DotEnvBound reads. A '$' just before a range is still
// read as it was: a range starts with a quote or a '#', neither of which goes on a reference or a `$$`.
func maskLiteral(src string, literal [][2]int) string {
	var b []byte
	for _, r := range literal {
		for i := r[0]; i < r[1]; i++ {
			if src[i] == '$' {
				if b == nil {
					b = []byte(src)
				}
				b[i] = '_'
			}
		}
	}
	if b == nil {
		return src
	}
	return string(b)
}

// afterLine is s after its first newline ("" when it has none).
func afterLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[i+1:]
	}
	return ""
}

// dotEnvSpace is compose-go's isSpace: a space that isn't a line break.
func dotEnvSpace(r rune) bool {
	switch r {
	case '\t', '\v', '\f', '\r', ' ', 0x85, 0xA0:
		return true
	}
	return false
}

// dotEnvStatementStart skips space and comment lines (compose-go's getStatementStart).
// comment is called with each comment it skips, from its '#' to the end of src.
func dotEnvStatementStart(src string, comment func(string)) string {
	for {
		pos := strings.IndexFunc(src, func(r rune) bool { return !unicode.IsSpace(r) })
		if pos < 0 {
			return ""
		}
		src = src[pos:]
		if src[0] != '#' {
			return src
		}
		comment(src)
		nl := strings.IndexByte(src, '\n')
		if nl < 0 {
			return ""
		}
		src = src[nl:]
	}
}

// dotEnvKey reads a statement's key (compose-go's locateKeyName): ok is false where compose refuses it.
func dotEnvKey(src string) (key, left string, inherited, ok bool) {
	// ^export\s+ (RE2's \s: tab, newline, form feed, carriage return, space)
	if strings.HasPrefix(src, "export") && len(src) > len("export") && strings.IndexByte("\t\n\f\r ", src[len("export")]) >= 0 {
		src = strings.TrimLeftFunc(src[len("export"):], dotEnvSpace)
	}
	offset := 0
loop:
	for i, r := range src {
		if dotEnvSpace(r) {
			continue
		}
		switch r {
		case '=', ':', '\n':
			key, offset, inherited = src[:i], i+1, r == '\n'
			break loop
		case '_', '.', '-', '[', ']':
		default:
			if !unicode.IsLetter(r) && !unicode.IsNumber(r) {
				return "", "", false, false
			}
		}
	}
	if src == "" {
		return "", "", false, false
	}
	// No '=', ':' or newline before the end: compose reads the key as "" and the text as its value.
	return strings.TrimRightFunc(key, unicode.IsSpace), strings.TrimLeftFunc(src[offset:], dotEnvSpace), inherited, true
}

// dotEnvValue reads a statement's value (compose-go's extractVarValue): ok is false for an unterminated
// quote.
func dotEnvValue(src string) (dotEnvStmt, string, bool) {
	if src == "" || src[0] != '"' && src[0] != '\'' {
		value, rest, _ := strings.Cut(src, "\n")
		value, _, _ = strings.Cut(value, " #")
		return dotEnvStmt{text: strings.TrimRightFunc(value, unicode.IsSpace)}, rest, true
	}
	quote := src[0]
	var chars strings.Builder
	esc := false
	for i := 1; i < len(src); i++ {
		c := src[i]
		if c != quote {
			if !esc && c == '\\' {
				esc = true
				continue
			}
			if esc {
				esc = false
				chars.WriteByte('\\')
			}
			chars.WriteByte(c)
			continue
		}
		if esc {
			esc = false
			chars.WriteByte(c)
			continue
		}
		if quote == '"' {
			text, escapes := dotEnvEscapes(chars.String())
			return dotEnvStmt{text: text, escapes: escapes}, src[i+1:], true
		}
		return dotEnvStmt{text: chars.String(), kind: stmtLiteral}, src[i+1:], true
	}
	return dotEnvStmt{}, "", false
}

var dotEnvEscapeRe = regexp.MustCompile(`(\\(?:[abcfnrtv$"\\]|0\d{0,3}))`)

// dotEnvEscapes is compose-go's expandEscapes, which runs on a double-quoted value before its variables are
// filled in: `\$` becomes `$$`, `\0NNN` an octal character (`\0044` is a '$'), `\n` and the rest of Go's
// one-letter escapes their character. n is the number of escapes rewritten: compose makes a call for each
// (boundDotEnv charges it).
func dotEnvEscapes(s string) (out string, n int) {
	if strings.IndexByte(s, '\\') < 0 {
		return s, 0
	}
	out = dotEnvEscapeRe.ReplaceAllStringFunc(s, func(m string) string {
		n++
		if m == `\$` {
			return "$$"
		}
		if strings.HasPrefix(m, `\0`) {
			m = strings.Replace(m, `\0`, `\`, 1)
		}
		v, _, _, err := strconv.UnquoteChar(m, '"')
		if err != nil {
			return m
		}
		return string(v)
	})
	return out, n
}

// lineDotEnvStatements is src read line by line (DotEnvBound's second reading). A value's text runs from
// after its separator to the start of the next KEY= or KEY: line, so the blank, comment and other lines
// in between count with it.
func lineDotEnvStatements(src string) []dotEnvStmt {
	var out []dotEnvStmt
	start, key := -1, ""
	flush := func(end int) {
		if start >= 0 {
			out = append(out, dotEnvStmt{key: key, text: src[start:end]})
		}
	}
	for pos := 0; pos < len(src); {
		end := len(src)
		if i := strings.IndexByte(src[pos:], '\n'); i >= 0 {
			end = pos + i
		}
		line := strings.TrimLeftFunc(src[pos:end], unicode.IsSpace)
		switch k, valueAt, ok := lineDotEnvKey(line); {
		case ok:
			flush(pos)
			start, key = end-len(line)+valueAt, k
		case line == "" || line[0] == '#':
		case start < 0:
			start, key = end-len(line), "" // a line of text before any key
		}
		pos = end + 1
	}
	flush(len(src))
	return out
}

// lineDotEnvKey reads `[export ]KEY[ ]=` or `…:` at the start of line: the key and where the value starts.
func lineDotEnvKey(line string) (string, int, bool) {
	i := 0
	if strings.HasPrefix(line, "export") && len(line) > len("export") && unicode.IsSpace(rune(line[len("export")])) {
		i = len(line) - len(strings.TrimLeftFunc(line[len("export"):], unicode.IsSpace))
	}
	j := i
	for j < len(line) {
		r, n := utf8.DecodeRuneInString(line[j:])
		if r != '_' && r != '.' && r != '-' && r != '[' && r != ']' && !unicode.IsLetter(r) && !unicode.IsNumber(r) {
			break
		}
		j += n
	}
	k := j
	for k < len(line) && (line[k] == ' ' || line[k] == '\t') {
		k++
	}
	if j == i || k == len(line) || line[k] != '=' && line[k] != ':' {
		return "", 0, false
	}
	return line[i:j], k + 1, true
}

// ProcessEnvValueMax bounds a value docker compose finds in its own process environment, for a reference
// its env file doesn't define, or does define while the process environment defines it too (compose's process
// environment wins over the env file): the longest value of Mooring's own environment (dockerexec passes
// compose a few of these keys, never more), and at least 4096 bytes.
// Intentional: the floor covers what is added on the way to compose: the docker CLI's variables for its
// plugin and PWD (a path, so at most PATH_MAX).
func ProcessEnvValueMax() int {
	n := 4096
	for _, kv := range os.Environ() {
		if i := strings.IndexByte(kv, '='); i >= 0 {
			n = max(n, len(kv)-i-1)
		}
	}
	return n
}

// MaxInterpolated is the validator's bound on the values of one compose document that hold a variable, all
// of them together, once their variables are filled in.
const MaxInterpolated = maxInterpolated
