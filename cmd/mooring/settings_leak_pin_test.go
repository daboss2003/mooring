package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The key a signed row (a dashboard settings version, the Caddy build record) may verify under besides
// encryption_key is encryption_key_previous only while it is not declared leaked (signaturePrevious).
// Every reader of the stored settings versions in this package (settingsstore.New,
// settingsstore.ReadLatest) and every guard of the Caddy build record (caddyPinOptions, serveCaddyPin)
// must get that key from signaturePrevious, serveSignaturePrevious or signaturePreviousFile: one given
// encryption_key_previous itself accepts what a leaked key signed.
//
// The checks read the source of every non-test file: function declarations and the function literals of
// package-level var declarations (serveRekeySteps).

const settingsstorePath = "github.com/daboss2003/mooring/internal/settingsstore"

// signaturePreviousFuncs are the functions whose first result is the key a reader may be given.
var signaturePreviousFuncs = map[string]bool{"signaturePrevious": true, "serveSignaturePrevious": true, "signaturePreviousFile": true}

// settingsReaderArg is the index of the previous-key argument of each settingsstore reader.
var settingsReaderArg = map[string]int{"New": 2, "ReadLatest": 3}

// settingsResignException is the one call allowed another key: the key-change pass's re-sign step,
// which signs again under encryption_key what verifies under encryption_key_previous
// (Store.ResignFrom). It is in serve_rekey.go, in a function literal that calls ResignFrom.
const settingsResignException = "serve_rekey.go"

// pinScope is one function a pin checks: a declaration, or a function literal a package-level var holds.
type pinScope struct {
	name   string
	params *ast.FieldList
	fields []*ast.FieldList // receiver, parameters, results
	body   *ast.BlockStmt
}

// pinScopes are the functions of f: its declarations with a body and the function literals of its
// package-level var declarations.
func pinScopes(f *ast.File) []pinScope {
	var out []pinScope
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Body != nil {
				out = append(out, pinScope{d.Name.Name, d.Type.Params, []*ast.FieldList{d.Recv, d.Type.Params, d.Type.Results}, d.Body})
			}
		case *ast.GenDecl:
			if d.Tok != token.VAR {
				continue
			}
			for _, spec := range d.Specs {
				vs := spec.(*ast.ValueSpec)
				for i, v := range vs.Values {
					lit, ok := v.(*ast.FuncLit)
					if !ok {
						continue
					}
					name := "var"
					if i < len(vs.Names) {
						name = vs.Names[i].Name
					}
					out = append(out, pinScope{name, lit.Type.Params, []*ast.FieldList{lit.Type.Params, lit.Type.Results}, lit.Body})
				}
			}
		}
	}
	return out
}

// signatureVars are the names a scope assigns from a signaturePreviousFuncs call or declares without a
// value (fromSig: such a var holds nil, which trusts encryption_key alone) and the names it assigns or
// declares any other way, its parameters included, or whose address it takes (other).
func signatureVars(sc pinScope) (fromSig, other map[string]bool) {
	fromSig, other = map[string]bool{}, map[string]bool{}
	isSig := func(e ast.Expr) bool {
		call, ok := e.(*ast.CallExpr)
		if !ok {
			return false
		}
		id, ok := call.Fun.(*ast.Ident)
		return ok && signaturePreviousFuncs[id.Name]
	}
	assign := func(lhs []ast.Expr, rhs []ast.Expr) {
		for i, l := range lhs {
			id, ok := l.(*ast.Ident)
			if !ok || id.Name == "_" {
				continue
			}
			sig := (len(rhs) == 1 && i == 0 && isSig(rhs[0])) || (len(rhs) == len(lhs) && len(rhs) > 1 && isSig(rhs[i]))
			if sig {
				fromSig[id.Name] = true
			} else {
				other[id.Name] = true
			}
		}
	}
	for _, fl := range sc.fields {
		if fl == nil {
			continue
		}
		for _, f := range fl.List {
			for _, n := range f.Names {
				other[n.Name] = true
			}
		}
	}
	ast.Inspect(sc.body, func(n ast.Node) bool {
		switch s := n.(type) {
		case *ast.AssignStmt:
			assign(s.Lhs, s.Rhs)
		case *ast.ValueSpec:
			if len(s.Values) == 0 {
				for _, n := range s.Names {
					fromSig[n.Name] = true
				}
				return true
			}
			lhs := make([]ast.Expr, len(s.Names))
			for i, n := range s.Names {
				lhs[i] = n
			}
			assign(lhs, s.Values)
		case *ast.RangeStmt:
			assign([]ast.Expr{s.Key, s.Value}, nil)
		case *ast.UnaryExpr:
			if id, ok := s.X.(*ast.Ident); ok && s.Op == token.AND {
				other[id.Name] = true
			}
		case *ast.FuncLit:
			for _, f := range s.Type.Params.List {
				for _, n := range f.Names {
					other[n.Name] = true
				}
			}
		}
		return true
	})
	return fromSig, other
}

// isNil reports whether e is the identifier nil.
func isNil(e ast.Expr) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == "nil"
}

// callsResignFrom reports whether lit's body calls a ResignFrom method.
func callsResignFrom(lit *ast.FuncLit) bool {
	found := false
	ast.Inspect(lit.Body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "ResignFrom" {
				found = true
			}
		}
		return !found
	})
	return found
}

// checkSettingsReaderKeys returns a problem for every call of a settingsstore reader in src (one file,
// named name) whose previous-key argument is not nil, a signaturePrevious call or an identifier the
// enclosing function assigns only from a signaturePreviousFuncs call, and for every use of a reader
// other than a call. calls counts
// the calls seen, allowed the re-sign exceptions taken.
//
// Intentional: nil passes. A reader given nil verifies under encryption_key alone and never accepts what
// a leaked key signed; the key-change pass's count step reads that way on purpose (it counts, read-only,
// the versions encryption_key alone does not verify).
func checkSettingsReaderKeys(name string, src []byte) (problems []string, calls, allowed int, err error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, 0, 0, err
	}
	pkg := ""
	for _, imp := range f.Imports {
		if p, _ := strconv.Unquote(imp.Path.Value); p == settingsstorePath {
			pkg = "settingsstore"
			if imp.Name != nil {
				pkg = imp.Name.Name
			}
		}
	}
	if pkg == "" {
		return nil, 0, 0, nil
	}
	reader := func(e ast.Expr) (string, bool) {
		sel, ok := e.(*ast.SelectorExpr)
		if !ok {
			return "", false
		}
		x, ok := sel.X.(*ast.Ident)
		_, r := settingsReaderArg[sel.Sel.Name]
		return sel.Sel.Name, ok && x.Name == pkg && r
	}
	for _, sc := range pinScopes(f) {
		fromSig, other := signatureVars(sc)
		var walk func(n ast.Node, inResign bool)
		walk = func(n ast.Node, inResign bool) {
			ast.Inspect(n, func(m ast.Node) bool {
				if lit, ok := m.(*ast.FuncLit); ok && m != n {
					walk(lit, inResign || callsResignFrom(lit))
					return false
				}
				if sel, ok := m.(*ast.SelectorExpr); ok {
					// A reader that is not called here (a function value) can't be checked.
					if fn, ok := reader(sel); ok {
						at := fset.Position(sel.Pos())
						problems = append(problems, fmt.Sprintf("%s:%d: %s.%s used as a value in %s", name, at.Line, pkg, fn, sc.name))
					}
					return true
				}
				call, ok := m.(*ast.CallExpr)
				if !ok {
					return true
				}
				fn, ok := reader(call.Fun)
				if !ok {
					return true
				}
				// The selector of the call is the call's own: not a use as a value.
				for _, a := range call.Args {
					ast.Inspect(a, func(m ast.Node) bool {
						if lit, ok := m.(*ast.FuncLit); ok {
							walk(lit, inResign || callsResignFrom(lit))
							return false
						}
						if sel, ok := m.(*ast.SelectorExpr); ok {
							if fn, ok := reader(sel); ok {
								at := fset.Position(sel.Pos())
								problems = append(problems, fmt.Sprintf("%s:%d: %s.%s used as a value in %s", name, at.Line, pkg, fn, sc.name))
							}
						}
						return true
					})
				}
				calls++
				at := fset.Position(call.Pos())
				idx := settingsReaderArg[fn]
				switch {
				case len(call.Args) <= idx:
					problems = append(problems, fmt.Sprintf("%s:%d: %s.%s with %d arguments", name, at.Line, pkg, fn, len(call.Args)))
				case isNil(call.Args[idx]), isSigCall(call.Args[idx]), isSigIdent(call.Args[idx], fromSig, other):
				case inResign && filepath.Base(name) == settingsResignException && fn == "New":
					allowed++
				default:
					problems = append(problems, fmt.Sprintf("%s:%d: %s.%s in %s: the previous key must be nil or a variable assigned only from signaturePrevious, serveSignaturePrevious or signaturePreviousFile in this function",
						name, at.Line, pkg, fn, sc.name))
				}
				return false
			})
		}
		walk(sc.body, false)
	}
	return problems, calls, allowed, nil
}

// isSigIdent reports whether e is a name assigned only from a signaturePreviousFuncs call.
func isSigIdent(e ast.Expr, fromSig, other map[string]bool) bool {
	id, ok := e.(*ast.Ident)
	return ok && fromSig[id.Name] && !other[id.Name]
}

// caddyGuards are the guards of the Caddy build record and the index of their sigPrev argument:
// caddyPinOptions, and every function (a declaration without a receiver, in files) that passes one of its
// own parameters, unchanged, as a guard's sigPrev (serveCaddyPin, serveCaddyPinWith). Such a parameter is
// then checked at the function's own calls.
func caddyGuards(files map[string]*ast.File) map[string]int {
	guards := map[string]int{"caddyPinOptions": 2}
	for changed := true; changed; {
		changed = false
		for _, f := range files {
			for _, decl := range f.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil || fn.Recv != nil {
					continue
				}
				if _, known := guards[fn.Name.Name]; known {
					continue
				}
				sc := pinScope{fn.Name.Name, fn.Type.Params, []*ast.FieldList{fn.Type.Params, fn.Type.Results}, fn.Body}
				if i, ok := passedOnParam(sc, guards); ok {
					guards[fn.Name.Name] = i
					changed = true
				}
			}
		}
	}
	return guards
}

// passedOnParam is the index of a parameter of sc that sc passes, never changed, as a guard's sigPrev.
func passedOnParam(sc pinScope, guards map[string]int) (int, bool) {
	params := map[string]int{}
	i := 0
	for _, fl := range sc.params.List {
		for _, n := range fl.Names {
			params[n.Name] = i
			i++
		}
		if len(fl.Names) == 0 {
			i++
		}
	}
	changed := changedNames(sc.body)
	found, at := false, 0
	ast.Inspect(sc.body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		fid, ok := call.Fun.(*ast.Ident)
		if !ok {
			return true
		}
		idx, guard := guards[fid.Name]
		if !guard || len(call.Args) <= idx {
			return true
		}
		if id, ok := call.Args[idx].(*ast.Ident); ok && !changed[id.Name] {
			if p, ok := params[id.Name]; ok {
				found, at = true, p
			}
		}
		return true
	})
	return at, found
}

// changedNames are the names body assigns or takes the address of.
func changedNames(body *ast.BlockStmt) map[string]bool {
	out := map[string]bool{}
	ast.Inspect(body, func(n ast.Node) bool {
		switch s := n.(type) {
		case *ast.AssignStmt:
			for _, l := range s.Lhs {
				if id, ok := l.(*ast.Ident); ok {
					out[id.Name] = true
				}
			}
		case *ast.UnaryExpr:
			if id, ok := s.X.(*ast.Ident); ok && s.Op == token.AND {
				out[id.Name] = true
			}
		}
		return true
	})
	return out
}

// isSigCall reports whether e is a call of a signaturePreviousFuncs function.
func isSigCall(e ast.Expr) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	id, ok := call.Fun.(*ast.Ident)
	return ok && signaturePreviousFuncs[id.Name]
}

// checkCaddyPinKeys returns a problem for every call of a guard of the Caddy build record (guards) in f
// (one file, named name) whose sigPrev argument is not nil, a signaturePrevious call or an identifier
// the enclosing function assigns only from a signaturePreviousFuncs call, unless it is the enclosing
// guard's own sigPrev parameter passed on unchanged; and for every use of a guard other than a call.
// calls counts the calls seen.
func checkCaddyPinKeys(name string, fset *token.FileSet, f *ast.File, guards map[string]int) (problems []string, calls int) {
	for _, sc := range pinScopes(f) {
		fromSig, other := signatureVars(sc)
		passOn := ""
		if idx, ok := guards[sc.name]; ok {
			i := 0
			for _, fl := range sc.params.List {
				for _, n := range fl.Names {
					if i == idx {
						passOn = n.Name
					}
					i++
				}
			}
		}
		changed := changedNames(sc.body)
		calledAt := map[*ast.Ident]bool{}
		ast.Inspect(sc.body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			fid, ok := call.Fun.(*ast.Ident)
			if !ok {
				return true
			}
			idx, guard := guards[fid.Name]
			if !guard {
				return true
			}
			calledAt[fid] = true
			calls++
			at := fset.Position(call.Pos())
			if len(call.Args) <= idx {
				problems = append(problems, fmt.Sprintf("%s:%d: %s with %d arguments", name, at.Line, fid.Name, len(call.Args)))
				return true
			}
			arg := call.Args[idx]
			id, isID := arg.(*ast.Ident)
			switch {
			case isNil(arg), isSigCall(arg), isSigIdent(arg, fromSig, other):
			case isID && passOn != "" && id.Name == passOn && !changed[passOn]:
			default:
				problems = append(problems, fmt.Sprintf("%s:%d: %s in %s: sigPrev must be nil, a signaturePrevious call or a variable assigned only from signaturePrevious, serveSignaturePrevious or signaturePreviousFile in this function",
					name, at.Line, fid.Name, sc.name))
			}
			return true
		})
		ast.Inspect(sc.body, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && !calledAt[id] {
				if _, guard := guards[id.Name]; guard {
					at := fset.Position(id.Pos())
					problems = append(problems, fmt.Sprintf("%s:%d: %s used as a value in %s", name, at.Line, id.Name, sc.name))
				}
			}
			return true
		})
	}
	return problems, calls
}

// checkCaddyPinSources is checkCaddyPinKeys on every file of srcs (name → source), with the guards they
// derive (caddyGuards).
func checkCaddyPinSources(srcs map[string][]byte) (problems []string, calls int, guards map[string]int, err error) {
	fset := token.NewFileSet()
	files := map[string]*ast.File{}
	for name, src := range srcs {
		f, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
		if err != nil {
			return nil, 0, nil, err
		}
		files[name] = f
	}
	guards = caddyGuards(files)
	for name, f := range files {
		p, c := checkCaddyPinKeys(name, fset, f, guards)
		problems, calls = append(problems, p...), calls+c
	}
	return problems, calls, guards, nil
}

// pinSources are this package's non-test Go files.
func pinSources(t *testing.T) map[string][]byte {
	t.Helper()
	ents, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, e := range ents {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name) // #nosec G304 -- a source file of this package
		if err != nil {
			t.Fatal(err)
		}
		out[name] = src
	}
	return out
}

// Every settingsstore reader in this package's code gets its previous key from signaturePrevious, or nil.
func TestSettingsReadersUseSignaturePrevious(t *testing.T) {
	var problems []string
	calls, allowed := 0, 0
	for name, src := range pinSources(t) {
		p, c, a, err := checkSettingsReaderKeys(name, src)
		if err != nil {
			t.Fatal(err)
		}
		problems, calls, allowed = append(problems, p...), calls+c, allowed+a
	}
	sort.Strings(problems)
	for _, p := range problems {
		t.Error(p)
	}
	// serve's start and Restart check, the two read-only loaders, the settings CLI's history, writer
	// and show, settingsLeakCheck, and the key-change pass's re-sign and count steps.
	if calls < 10 {
		t.Fatalf("found %d settingsstore reader calls, want at least 10: the detector is broken", calls)
	}
	// The exception is taken exactly once: by the real re-sign step, which the detector must see.
	if allowed != 1 {
		t.Errorf("%d calls took the re-sign exception; want exactly 1, the key-change pass's settings step", allowed)
	}
}

// Every guard of the Caddy build record in this package's code gets its sigPrev from signaturePrevious.
func TestCaddyPinUsesSignaturePrevious(t *testing.T) {
	problems, calls, guards, err := checkCaddyPinSources(pinSources(t))
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(problems)
	for _, p := range problems {
		t.Error(p)
	}
	// doctor's guard, serve's guard (called by serve) and the options it builds.
	if calls < 3 || len(guards) < 2 {
		t.Fatalf("found %d Caddy guard calls of %v, want at least 3 calls of 2 guards: the detector is broken", calls, guards)
	}
}

// The detectors themselves: each wrong form is caught, the right ones are not.
func TestSettingsReaderKeyDetector(t *testing.T) {
	const head = "package main\n\nimport ss \"" + settingsstorePath + "\"\n\n"
	for _, tc := range []struct {
		name, file, body string
		bad              bool
		allowed          int
	}{
		{"from signaturePrevious", "a.go", `func f() { cur, prev := k(); sig := signaturePrevious(c, r, prev); ss.New(db, cur, sig) }`, false, 0},
		{"two results", "a.go", `func f() { sig, err := serveSignaturePrevious(c, db); _ = err; ss.ReadLatest(ctx, p, cur, sig) }`, false, 0},
		{"in a closure", "a.go", `func f() { g(func() { sig, _ := signaturePreviousFile(ctx, c, p); ss.New(db, cur, sig) }) }`, false, 0},
		{"nil", "a.go", `func f() { ss.New(db, cur, nil) }`, false, 0},
		{"a signaturePrevious call", "a.go", `func f() { ss.New(db, cur, signaturePrevious(c, ks, prev)) }`, false, 0},
		{"declared without a value", "a.go", `func f() { var sig []byte; ss.New(db, cur, sig) }`, false, 0},
		{"the raw previous key", "a.go", `func f() { cur, prev := k(); ss.New(db, cur, prev) }`, true, 0},
		{"ReadLatest with the raw key", "a.go", `func f() { ss.ReadLatest(ctx, p, cur, prev) }`, true, 0},
		{"assigned again", "a.go", `func f() { sig := signaturePrevious(c, r, prev); sig = prev; ss.New(db, cur, sig) }`, true, 0},
		{"its address taken", "a.go", `func f() { sig := signaturePrevious(c, r, prev); p := &sig; *p = prev; ss.New(db, cur, sig) }`, true, 0},
		{"a parameter", "a.go", `func f(sig []byte) { ss.New(db, cur, sig) }`, true, 0},
		{"an expression", "a.go", `func f() { ss.New(db, cur, signaturePrevious(c, r, prev)[:]) }`, true, 0},
		{"a package-level var function, raw key", "a.go", `var f = func(cur, prev []byte) { ss.New(db, cur, prev) }`, true, 0},
		{"a package-level var function, ReadLatest", "a.go", `var f = func() { ss.ReadLatest(ctx, p, cur, prev) }`, true, 0},
		{"a package-level var function, signaturePrevious", "a.go", `var f = func() { sig := signaturePrevious(c, r, prev); ss.New(db, cur, sig) }`, false, 0},
		{"the re-sign step", "serve_rekey.go", `func f() { g(func() { s, _ := ss.New(db, key, prev); s.ResignFrom(ctx, prev) }) }`, false, 1},
		{"the re-sign step in a var", "serve_rekey.go", `var f = func() { g(func() { s, _ := ss.New(db, key, prev); s.ResignFrom(ctx, prev) }) }`, false, 1},
		{"re-sign shape elsewhere", "b.go", `func f() { g(func() { s, _ := ss.New(db, key, prev); s.ResignFrom(ctx, prev) }) }`, true, 0},
		{"no ResignFrom in serve_rekey.go", "serve_rekey.go", `func f() { g(func() { ss.New(db, key, prev) }) }`, true, 0},
	} {
		problems, calls, allowed, err := checkSettingsReaderKeys(tc.file, []byte(head+tc.body+"\n"))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if calls != 1 || (len(problems) > 0) != tc.bad || allowed != tc.allowed {
			t.Errorf("%s: %d calls, %d allowed, problems %q; want bad=%v allowed=%d", tc.name, calls, allowed, problems, tc.bad, tc.allowed)
		}
	}
	// A reader used as a function value is not a call the detector can check.
	problems, _, _, err := checkSettingsReaderKeys("a.go", []byte(head+`func f() { n := ss.New; n(db, cur, prev) }`+"\n"))
	if err != nil || len(problems) == 0 {
		t.Errorf("a reader used as a value: problems %q, %v", problems, err)
	}
}

func TestCaddyPinKeyDetector(t *testing.T) {
	const head = "package main\n\n"
	// serve passes its sigPrev on through two wrappers, as cmd_serve.go does.
	const wrappers = "func serveCaddyPin(ctx context.Context, cfg *config.Config, sigPrev []byte) *edge.BinPin { return serveCaddyPinWith(ctx, cfg, sigPrev, nil) }\n" +
		"func serveCaddyPinWith(ctx context.Context, cfg *config.Config, sigPrev []byte, next func() []byte) *edge.BinPin { opt, _ := caddyPinOptions(cfg, dir, sigPrev); return use(opt) }\n"
	for _, tc := range []struct {
		name, body string
		calls      int
		bad        bool
	}{
		{"from serveSignaturePrevious", `func f() { sigPrev, err := serveSignaturePrevious(c, db); _ = err; serveCaddyPinWith(ctx, cfg, sigPrev, n, m, a, l) }`, 3, false},
		{"from signaturePreviousFile after a declaration", `func f() { var sigPrev []byte; if c != nil { sigPrev, err = signaturePreviousFile(ctx, c, p) }; caddyPinOptions(c, d, sigPrev) }`, 3, false},
		{"a signaturePrevious call", `func f() { caddyPinOptions(c, d, signaturePrevious(c, ks, prev)) }`, 3, false},
		{"nil", `func f() { caddyPinOptions(c, d, nil) }`, 3, false},
		{"through the wrappers", `func f() { sigPrev, _ := serveSignaturePrevious(c, db); serveCaddyPin(ctx, cfg, sigPrev) }`, 3, false},
		{"the raw previous key to a wrapper", `func f() { _, prev, _ := configKeys(cfg); serveCaddyPin(ctx, cfg, prev, m, a, l) }`, 3, true},
		{"the raw previous key to the inner wrapper", `func f() { _, prev, _ := configKeys(cfg); serveCaddyPinWith(ctx, cfg, prev, n, m, a, l) }`, 3, true},
		{"an expression", `func f() { serveCaddyPinWith(ctx, cfg, func() []byte { _, p, _ := configKeys(cfg); return p }(), n, m, a, l) }`, 3, true},
		{"an expression of signaturePrevious", `func f() { caddyPinOptions(c, d, signaturePrevious(c, ks, prev)[:]) }`, 3, true},
		{"a new wrapper called with the raw key", `func h(sp []byte) { caddyPinOptions(cfg, dir, sp) }; func g() { h(prev) }`, 4, true},
		{"a wrapper that changes its parameter", `func h(sp []byte) { sp = prev; caddyPinOptions(cfg, dir, sp) }`, 3, true},
		{"assigned again", `func f() { sigPrev := signaturePrevious(c, ks, prev); sigPrev = prev; caddyPinOptions(c, d, sigPrev) }`, 3, true},
		{"a package-level var function", `var f = func(prev []byte) { caddyPinOptions(c, d, prev) }`, 3, true},
		{"a guard used as a value", `func f() { g := caddyPinOptions; g(c, d, prev) }`, 2, true},
	} {
		problems, calls, _, err := checkCaddyPinSources(map[string][]byte{"w.go": []byte(head + wrappers), "a.go": []byte(head + tc.body + "\n")})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if calls != tc.calls || (len(problems) > 0) != tc.bad {
			t.Errorf("%s: %d calls, problems %q; want %d calls, bad=%v", tc.name, calls, problems, tc.calls, tc.bad)
		}
	}
}
