package builder

import (
	"strings"
	"testing"
)

// A Dockerfile COPY reads white space as the end of a path: build.dir "public ." made the static image copy
// public AND the whole repository. Every builder refuses a build.dir with white space in it, a definition stored
// before mooring.yaml refused one included.
func TestGenerateRefusesWhiteSpaceInBuildDir(t *testing.T) {
	files := map[string]bool{"index.html": true, "package.json": true, "go.mod": true, "requirements.txt": true, "Gemfile": true, "composer.json": true}
	for _, dir := range []string{"public .", "public\t.", "a b", " public", "public ", "pub\vlic", "pub\flic", "pub\rlic", "pub\u00a0lic", "pub\u2003lic", "pub\u0085lic", "pub\u2028lic", "pub\u3000lic"} {
		for _, lang := range []string{"static", "node", "go", "python", "ruby", "php", "generic"} {
			s := Spec{Language: lang, Dir: dir, Base: "debian:12"}
			df, err := Generate(s, files)
			if err == nil || !strings.Contains(err.Error(), "contains white space") {
				t.Errorf("%s, build.dir %q: err %v\n%s", lang, dir, err, df)
			}
		}
	}
	for _, dir := range []string{"public", "web/public", "pub-lic_1.x", "é"} {
		if _, err := Generate(Spec{Language: "static", Dir: dir}, files); err != nil {
			t.Errorf("build.dir %q: %v", dir, err)
		}
	}
	_, err := Generate(Spec{Language: "static", Dir: "public ."}, nil)
	if want := `build.dir "public ." contains white space, which the generated Dockerfile's COPY would read as more than one path: rename the folder so its path has none`; err == nil || err.Error() != want {
		t.Errorf("got  %v\nwant %s", err, want)
	}
}

// build.output "dist /app" made `COPY --from=build /app/dist /app /usr/share/nginx/html` serve the whole build
// stage, the source and its .env included. It is refused like build.dir, by every builder.
func TestGenerateRefusesWhiteSpaceInBuildOutput(t *testing.T) {
	files := map[string]bool{"index.html": true, "package.json": true}
	for _, out := range []string{"dist /app", "dist\t/app", "dist .", " dist", "dist ", "di\u00a0st", "di\u2028st"} {
		for _, lang := range []string{"static", "node", "generic"} {
			s := Spec{Language: lang, Build: "npm run build", Output: out, Base: "debian:12"}
			df, err := Generate(s, files)
			if err == nil || !strings.Contains(err.Error(), "contains white space") {
				t.Errorf("%s, build.output %q: err %v\n%s", lang, out, err, df)
			}
		}
	}
	_, err := Generate(Spec{Language: "static", Build: "npm run build", Output: "dist /app"}, files)
	if want := `build.output "dist /app" contains white space, which the generated Dockerfile's COPY would read as more than one path: rename the folder so its path has none`; err == nil || err.Error() != want {
		t.Errorf("got  %v\nwant %s", err, want)
	}
	df, err := Generate(Spec{Language: "static", Build: "npm run build", Output: "build/web"}, files)
	if err != nil || !strings.Contains(df, "COPY --from=build /app/build/web /usr/share/nginx/html\n") {
		t.Errorf("build.output build/web: %v\n%s", err, df)
	}
}

// A build.dir goes first on a COPY line, where Docker reads a word starting with "--" as an option
// (`COPY --chown=0:0 .`): such a build.dir is refused. A single "-" is a path to Docker (`COPY -site ...` copies
// the folder -site), and build.output follows "/app/" on its line: both are accepted.
func TestGenerateRefusesTwoDashesAtTheStartOfBuildDir(t *testing.T) {
	files := map[string]bool{"index.html": true, "package.json": true}
	for _, s := range []Spec{
		{Language: "static", Dir: "--chown=0:0"},
		{Language: "static", Dir: "--"},
		{Language: "node", Dir: "--from=alpine"},
	} {
		if df, err := Generate(s, files); err == nil || !strings.Contains(err.Error(), `starts with "--"`) {
			t.Errorf("%+v: err %v\n%s", s, err, df)
		}
	}
	_, err := Generate(Spec{Language: "static", Dir: "--chown=0:0"}, files)
	if want := `build.dir "--chown=0:0" starts with "--", which the generated Dockerfile's COPY would read as an option: rename the folder so its path doesn't start with "--"`; err == nil || err.Error() != want {
		t.Errorf("got  %v\nwant %s", err, want)
	}
	for _, c := range []struct {
		s    Spec
		line string
	}{
		{Spec{Language: "static", Dir: "-site"}, "COPY -site /usr/share/nginx/html"},
		{Spec{Language: "static", Dir: "-"}, "COPY - /usr/share/nginx/html"},
		{Spec{Language: "static", Dir: "./--x"}, "COPY ./--x /usr/share/nginx/html"},
		{Spec{Language: "static", Dir: "a--b"}, "COPY a--b /usr/share/nginx/html"},
		{Spec{Language: "static", Build: "npm run build", Output: "-dist"}, "COPY --from=build /app/-dist /usr/share/nginx/html"},
		{Spec{Language: "static", Build: "npm run build", Output: "--dist"}, "COPY --from=build /app/--dist /usr/share/nginx/html"},
	} {
		if df, err := Generate(c.s, files); err != nil || !strings.Contains(df, c.line+"\n") {
			t.Errorf("%+v: %v\n%s", c.s, err, df)
		}
	}
}

// Docker removes quotes from a COPY path: build.dir "'.'" copies the whole repository, "'/'" too, and the
// served-files check reads the literal path. build.dir and build.output are refused when they contain a quote.
func TestGenerateRefusesQuotesInABuildPath(t *testing.T) {
	files := map[string]bool{"index.html": true, "package.json": true}
	for _, s := range []Spec{
		{Language: "static", Dir: "'.'"},
		{Language: "static", Dir: `"."`},
		{Language: "static", Dir: "'..'"},
		{Language: "static", Dir: "public'/..'"},
		{Language: "static", Dir: "'/'"},
		{Language: "static", Dir: "it's"},
		{Language: "node", Dir: `a"b`},
		{Language: "static", Build: "npm run build", Output: "'.'"},
		{Language: "static", Build: "npm run build", Output: `dist"`},
	} {
		if df, err := Generate(s, files); err == nil || !strings.Contains(err.Error(), "contains a quote") {
			t.Errorf("%+v: err %v\n%s", s, err, df)
		}
	}
	_, err := Generate(Spec{Language: "static", Dir: "'.'"}, files)
	if want := `build.dir "'.'" contains a quote, which Docker removes from a COPY path: rename the folder so its path has none`; err == nil || err.Error() != want {
		t.Errorf("got  %v\nwant %s", err, want)
	}
	_, err = Generate(Spec{Language: "static", Build: "npm run build", Output: `"."`}, files)
	if want := `build.output "\".\"" contains a quote, which Docker removes from a COPY path: rename the folder so its path has none`; err == nil || err.Error() != want {
		t.Errorf("got  %v\nwant %s", err, want)
	}
}

// Docker expands variables and escapes in a COPY path: build.dir "${X:-.}" and "\." copy the whole repository,
// build.output "${X:-.}" the whole build stage, and the served-files check reads the literal path. build.dir and
// build.output are refused when they contain $ or \.
func TestGenerateRefusesDollarAndBackslashInABuildPath(t *testing.T) {
	files := map[string]bool{"index.html": true, "package.json": true}
	for _, s := range []Spec{
		{Language: "static", Dir: "${NOPE:-.}"},
		{Language: "static", Dir: "$HOME"},
		{Language: "static", Dir: "pub$lic"},
		{Language: "node", Dir: "${X}"},
		{Language: "static", Build: "npm run build", Output: "${NOPE:-.}"},
		{Language: "generic", Base: "debian:12", Output: "$X"},
	} {
		if df, err := Generate(s, files); err == nil || !strings.Contains(err.Error(), "contains $") {
			t.Errorf("%+v: err %v\n%s", s, err, df)
		}
	}
	for _, s := range []Spec{
		{Language: "static", Dir: `\.`},
		{Language: "static", Dir: `a\b`},
		{Language: "static", Build: "npm run build", Output: `di\st`},
	} {
		if df, err := Generate(s, files); err == nil || !strings.Contains(err.Error(), `contains \`) {
			t.Errorf("%+v: err %v\n%s", s, err, df)
		}
	}
	_, err := Generate(Spec{Language: "static", Dir: "${NOPE:-.}"}, files)
	if want := `build.dir "${NOPE:-.}" contains $, which Docker reads as a variable in a COPY path: rename the folder so its path has none`; err == nil || err.Error() != want {
		t.Errorf("got  %v\nwant %s", err, want)
	}
	_, err = Generate(Spec{Language: "static", Build: "npm run build", Output: `\.`}, files)
	if want := `build.output "\\." contains \, which Docker reads as an escape in a COPY path: rename the folder so its path has none`; err == nil || err.Error() != want {
		t.Errorf("got  %v\nwant %s", err, want)
	}
	for _, s := range []Spec{{Language: "static", Dir: "a_b.c-1"}, {Language: "static", Dir: "é/x"}, {Language: "static", Build: "npm run build", Output: "dist@1"}} {
		if _, err := Generate(s, files); err != nil {
			t.Errorf("%+v: %v", s, err)
		}
	}
}
