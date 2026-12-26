package definition

import (
	"strings"
	"testing"
)

func buildDirDef(dir string) string {
	return strings.Replace(goodDef, "      web:\n", "      site:\n        build: {language: static, dir: "+dir+"}\n      web:\n", 1)
}

// build.dir "public ." made the generated `COPY public . /usr/share/nginx/html` serve the whole repository: new
// input refuses white space in build.dir, at the key; a stored definition stays readable (its next deploy fails
// at the Dockerfile instead).
func TestBuildDirWithWhiteSpaceRefused(t *testing.T) {
	for _, dir := range []string{`"public ."`, `"public\t."`, `" public"`, `"public "`, `"a b/c"`, `"pub\u00a0lic"`, `"pub\u2028lic"`, `"pub\u0085lic"`} {
		src := buildDirDef(dir)
		_, err := Parse([]byte(src))
		d := diagOf(t, err)
		if len(d.Problems) != 1 || d.Problems[0].Path != "spec.compose.services.site.build.dir" || !strings.Contains(d.Problems[0].Msg, "contains white space") {
			t.Errorf("%s: %+v", dir, d.Problems)
			continue
		}
		stored, err := ParseStored([]byte(src))
		if err != nil {
			t.Errorf("%s: ParseStored: %v", dir, err)
			continue
		}
		if err := ValidateForSubmit(stored); err == nil || !strings.Contains(err.Error(), "contains white space") {
			t.Errorf("%s: ValidateForSubmit: %v", dir, err)
		}
	}
	_, err := Parse([]byte(buildDirDef(`"public ."`)))
	const want = `service "site" build.dir "public ." contains white space, which the generated Dockerfile's COPY would read as more than one path: rename the folder so its path has none`
	if d := diagOf(t, err); d.Problems[0].Msg != want || d.Problems[0].Line != 10 {
		t.Errorf("got %d %q\nwant %q", d.Problems[0].Line, d.Problems[0].Msg, want)
	}
	for _, dir := range []string{"public", "web/public", "pub-lic_1.x", `"é"`} {
		if _, err := Parse([]byte(buildDirDef(dir))); err != nil {
			t.Errorf("%s: %v", dir, err)
		}
	}
}

func buildDef(fields string) string {
	return strings.Replace(goodDef, "      web:\n", "      site:\n        build: {language: static, "+fields+"}\n      web:\n", 1)
}

// build.output is refused like build.dir: white space, $, \ or a quote in it, at the key; so is a build.dir that
// starts with "--". A stored definition stays readable (its next deploy fails at the Dockerfile instead).
func TestBuildPathsRefused(t *testing.T) {
	for _, tc := range []struct{ fields, key, want string }{
		{`build: "npm run build", output: "dist /app"`, "build.output", `service "site" build.output "dist /app" contains white space, which the generated Dockerfile's COPY would read as more than one path: rename the folder so its path has none`},
		{`build: "npm run build", output: "dist\t."`, "build.output", "contains white space"},
		{`build: "npm run build", output: "di\u2028st"`, "build.output", "contains white space"},
		{`dir: "--chown=0:0"`, "build.dir", `service "site" build.dir "--chown=0:0" starts with "--", which the generated Dockerfile's COPY would read as an option: rename the folder so its path doesn't start with "--"`},
		{`dir: "'.'"`, "build.dir", `service "site" build.dir "'.'" contains a quote, which Docker removes from a COPY path: rename the folder so its path has none`},
		{`dir: '"."'`, "build.dir", "contains a quote"},
		{`dir: "public'/..'"`, "build.dir", "contains a quote"},
		{`build: "npm run build", output: "'..'"`, "build.output", `service "site" build.output "'..'" contains a quote`},
		{`dir: "public .", output: "-dist"`, "build.dir", "contains white space"},
		{`dir: "${NOPE:-.}"`, "build.dir", `service "site" build.dir "${NOPE:-.}" contains $, which Docker reads as a variable in a COPY path: rename the folder so its path has none`},
		{`dir: $HOME`, "build.dir", "contains $"},
		{`build: "npm run build", output: "${NOPE:-.}"`, "build.output", `service "site" build.output "${NOPE:-.}" contains $`},
		{`dir: '\.'`, "build.dir", `service "site" build.dir "\\." contains \, which Docker reads as an escape in a COPY path: rename the folder so its path has none`},
		{`build: "npm run build", output: 'di\st'`, "build.output", `contains \`},
	} {
		src := buildDef(tc.fields)
		_, err := Parse([]byte(src))
		d := diagOf(t, err)
		if len(d.Problems) != 1 || d.Problems[0].Path != "spec.compose.services.site."+tc.key || !strings.Contains(d.Problems[0].Msg, tc.want) || d.Problems[0].Line != 10 {
			t.Errorf("%s: %+v", tc.fields, d.Problems)
			continue
		}
		stored, err := ParseStored([]byte(src))
		if err != nil {
			t.Errorf("%s: ParseStored: %v", tc.fields, err)
			continue
		}
		if err := ValidateForSubmit(stored); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: ValidateForSubmit: %v", tc.fields, err)
		}
	}
	for _, fields := range []string{`dir: ./-x`, `dir: a-b`, `build: "npm run build", output: dist-1`, `build: "npm run build", output: build/web`, `dir: "a_b.c@1"`, `dir: "-site"`, `build: "npm run build", output: "-dist"`, `build: "npm run build", output: "--dist"`} {
		if _, err := Parse([]byte(buildDef(fields))); err != nil {
			t.Errorf("%s: %v", fields, err)
		}
	}
}
