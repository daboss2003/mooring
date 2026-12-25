package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"testing"
)

// serve's wiring of the key change after a leak, read from cmd_serve.go's source (no test runs serve
// itself): the Settings page asks serve which stored versions are signed with a key declared leaked
// (SignedByLeaked), and the SIGHUP reload raises the alert about them (configReload.leaked). Without
// either, every behaviour test still passes.
func TestServeWiresSettingsLeak(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "cmd_serve.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var deps, reloads []*ast.CompositeLit
	ast.Inspect(f, func(n ast.Node) bool {
		lit, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		switch typ := lit.Type.(type) {
		case *ast.SelectorExpr:
			if x, ok := typ.X.(*ast.Ident); ok && x.Name == "web" && typ.Sel.Name == "SettingsDeps" {
				deps = append(deps, lit)
			}
		case *ast.Ident:
			if typ.Name == "configReload" {
				reloads = append(reloads, lit)
			}
		}
		return true
	})
	if len(deps) != 1 || len(reloads) != 1 {
		t.Fatalf("cmd_serve.go has %d web.SettingsDeps and %d configReload literals, want one each", len(deps), len(reloads))
	}
	for field, want := range map[string]string{"SignedByLeaked": "settings.signedByLeaked", "Restart": "restarter.Restart"} {
		if got := wiringSelector(wiringField(deps[0], field)); got != want {
			t.Errorf("web.SettingsDeps{%s: %q}, want %s", field, got, want)
		}
	}
	for field, want := range map[string][]string{"leaked": {"raiseSettingsLeakedFor"}, "tampered": {"raiseSettingsTampered"}} {
		fn, ok := wiringField(reloads[0], field).(*ast.FuncLit)
		if !ok || !wiringCalls(fn, want...) {
			t.Errorf("configReload{%s: ...} must be a func that calls %s", field, want[0])
		}
	}
	// The reload's alert says whether the key change is complete: the hook passes its own version and
	// "unfinished" on, unchanged (mutant MA06 passed false). The call is the hook's only statement, so
	// nothing rewrites a parameter before it.
	if fn, ok := wiringField(reloads[0], "leaked").(*ast.FuncLit); ok {
		var params []string
		for _, f := range fn.Type.Params.List {
			for _, n := range f.Names {
				params = append(params, n.Name)
			}
		}
		calls := wiringCallsTo(fn, "raiseSettingsLeakedFor")
		only := len(fn.Body.List) == 1 && len(calls) == 1
		if only {
			st, ok := fn.Body.List[0].(*ast.ExprStmt)
			only = ok && st.X == ast.Expr(calls[0])
		}
		if len(params) != 2 || !only || len(calls[0].Args) != 4 ||
			wiringIdent(calls[0].Args[1]) != params[0] || wiringIdent(calls[0].Args[2]) != params[1] {
			t.Errorf("configReload{leaked: ...} must be one call that passes its two parameters, in order, as raiseSettingsLeakedFor's version and unfinished")
		}
	}
}

// wiringCallsTo is fn's calls to the package function name.
func wiringCallsTo(fn *ast.FuncLit, name string) []*ast.CallExpr {
	var out []*ast.CallExpr
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if id, ok := call.Fun.(*ast.Ident); ok && id.Name == name {
				out = append(out, call)
			}
		}
		return true
	})
	return out
}

// wiringIdent is the name e is when it is a plain identifier ("" otherwise).
func wiringIdent(e ast.Expr) string {
	if id, ok := e.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

// wiringField is the value of field in the keyed composite literal lit (nil: not set).
func wiringField(lit *ast.CompositeLit, field string) ast.Expr {
	for _, e := range lit.Elts {
		if kv, ok := e.(*ast.KeyValueExpr); ok {
			if k, ok := kv.Key.(*ast.Ident); ok && k.Name == field {
				return kv.Value
			}
		}
	}
	return nil
}

// wiringSelector is "x.y" for the selector expression e ("" otherwise).
func wiringSelector(e ast.Expr) string {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	x, ok := sel.X.(*ast.Ident)
	if !ok {
		return ""
	}
	return x.Name + "." + sel.Sel.Name
}

// wiringCalls reports whether fn's body calls one of the package functions names.
func wiringCalls(fn *ast.FuncLit, names ...string) bool {
	found := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if id, ok := call.Fun.(*ast.Ident); ok && slices.Contains(names, id.Name) {
				found = true
			}
		}
		return !found
	})
	return found
}
