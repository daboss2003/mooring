package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/safefs"
	"github.com/daboss2003/mooring/internal/web"
)

// appRulesMaxBytes caps what doctor reads of one record (a record is a few hundred bytes).
const appRulesMaxBytes = 64 << 10

// appSlugRe is the name of an app's compose directory (an app slug).
var appSlugRe = regexp.MustCompile(`^[a-z][a-z0-9-]{1,30}$`)

// recordLinkFix is the fix of a record (or app compose directory) that is a link: the service never writes
// through a link nor replaces one, so it stays until someone removes it.
func recordLinkFix(path string) string {
	return "remove the link: sudo rm " + path + " (the service does not follow or replace a link there; it writes the record again when it next starts or deploys the app)"
}

// checkAppRules is doctor's `app rules` lines: one for every app the service recorded in
// <data_dir>/compose/<slug>/problems.json when it last started or deployed the app (web.AppRules): its
// deployed mooring.yaml breaks a rule this version enforces, or it has no compose file. Every line is a
// warn (owner decision: an app that can't be started is not a failure of the host). Files only: no database,
// no master key. No link is followed.
func checkAppRules(cfg *config.Config) []result {
	const name = "app rules"
	root := filepath.Join(doctorDataDir(cfg), "compose")
	ok := result{name, "ok", "every app has its compose file and no app's deployed mooring.yaml breaks a rule this version of Mooring enforces (checked when the service last started or deployed an app)", ""}
	fi, err := os.Lstat(root)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return []result{ok}
	case errors.Is(err, fs.ErrPermission):
		return []result{{name, "skip", "can't read " + root + " as this user", "sudo mooring doctor"}}
	case err != nil:
		return []result{{name, "warn", "can't read " + root + ": " + err.Error(), "sudo mooring doctor"}}
	case !fi.IsDir():
		return []result{{name, "warn", root + " is not a directory (a link is not followed)", "it holds the compose files Mooring generates: remove it, then restart the service (sudo systemctl restart mooring)"}}
	}
	entries, err := os.ReadDir(root)
	if errors.Is(err, fs.ErrPermission) {
		return []result{{name, "skip", "can't read " + root + " as this user", "sudo mooring doctor"}}
	}
	if err != nil {
		return []result{{name, "warn", "can't read " + root + ": " + err.Error(), "sudo mooring doctor"}}
	}
	var out []result
	for _, e := range entries { // sorted by name
		slug := e.Name()
		if !appSlugRe.MatchString(slug) {
			continue
		}
		dir := filepath.Join(root, slug)
		if e.Type()&fs.ModeSymlink != 0 {
			out = append(out, result{name, "warn", dir + " is a symbolic link (not followed): the service writes neither the app's compose file nor its record through it",
				recordLinkFix(dir) + ", then deploy " + slug + " again"})
			continue
		}
		path := filepath.Join(dir, web.AppRulesFile)
		rec, err := readAppRulesRecord(root, slug)
		var se *safefs.Error
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue // no record: nothing keeps the app from running or deploying
		case errors.Is(err, fs.ErrPermission):
			out = append(out, result{name, "skip", "can't read " + path + " as this user", "sudo mooring doctor"})
			continue
		case errors.Is(err, safefs.ErrSymlink):
			out = append(out, result{name, "warn", "can't read " + path + ": it is a symbolic link (not followed)", recordLinkFix(path)})
			continue
		case errors.As(err, &se):
			out = append(out, result{name, "warn", "can't read " + path + ": " + web.ComposeDirError(root, err).Error(),
				"remove it (sudo rm -r " + path + "); the service writes the record again when it next starts or deploys the app"})
			continue
		case err != nil:
			out = append(out, result{name, "warn", "can't read " + path + ": " + err.Error(),
				"the service writes it again when it starts: sudo systemctl restart mooring (apps keep running)"})
			continue
		}
		out = append(out, appRulesResult(slug, rec))
	}
	if len(out) == 0 {
		return []result{ok}
	}
	return out
}

// readAppRulesRecord reads and checks slug's record under root without following a link.
func readAppRulesRecord(root, slug string) (web.AppRules, error) {
	f, err := safefs.Open(root, slug+"/"+web.AppRulesFile)
	if err != nil {
		return web.AppRules{}, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, appRulesMaxBytes+1))
	if err != nil {
		return web.AppRules{}, err
	}
	if len(b) > appRulesMaxBytes {
		return web.AppRules{}, fmt.Errorf("it is larger than %d bytes", appRulesMaxBytes)
	}
	rec, err := web.DecodeAppRules(b)
	if err != nil {
		return web.AppRules{}, fmt.Errorf("it is not a record Mooring wrote (%v)", err)
	}
	return rec, nil
}

// appRulesResult is the line of one app's record: its first problem and where it is (or why it has no
// compose file), and what to do.
func appRulesResult(slug string, rec web.AppRules) result {
	if rec.Kind == web.AppRulesNoComposeFile {
		fix := "deploy " + slug + " again (a deploy writes its compose file); until then only stop works (the containers keep running)"
		if rec.EnvRefused() {
			// Intentional: a deploy alone doesn't fix an env Mooring can't hand to docker compose (the record is
			// written again after it, with the same reason): the app's .env or its variables do.
			fix = "for " + slug + ", " + rec.NoComposeFileFix() + "; until then only stop works (the containers keep running)"
		}
		if rec.KeyChangeReason() {
			fix += "; after a change of encryption_key, see docs/backup-and-recovery.md (The master key and key rotation)"
		}
		return result{"app rules", "warn", "app " + slug + " can't be started or restarted: " + rec.Reason, fix}
	}
	file := rec.File
	if file == "" {
		file = "mooring.yaml"
	}
	where := ""
	p := rec.Problems[0]
	if rec.Source != "provisioned" {
		where = p.Where(file)
	}
	detail := p.Rule
	if where != "" {
		detail += " (" + where + ")"
	}
	if n := len(rec.Problems) - 1; n > 0 {
		detail += " and " + strconv.Itoa(n) + " more (the app's page lists them)"
	}
	var fix string
	switch {
	case rec.Source == "provisioned":
		fix = "deploy " + slug + " from a mooring.yaml that passes"
	case p.Line > 0:
		fix = "change " + where + " and push it, then deploy " + slug
	case p.Path != "":
		fix = "change " + p.Path + " in " + file + " and push it, then deploy " + slug
	default:
		fix = "fix " + file + " and push it, then deploy " + slug
	}
	// Owner decision (2026-11-26): an app that can't be started is a warn, like every other app line.
	if rec.Kind == web.AppRulesBlocked {
		return result{"app rules", "warn", "app " + slug + " can't be started or restarted: " + detail, fix + "; until then only stop works (the containers keep running)"}
	}
	meanwhile := "; the app keeps running meanwhile"
	if rec.SetupCaptureRule() {
		meanwhile = "; the app keeps running meanwhile, but a setup run fails when it captures the file a setup.produces entry names"
	}
	return result{"app rules", "warn", "app " + slug + "'s deployed version can't be deployed again: " + detail, fix + meanwhile}
}
