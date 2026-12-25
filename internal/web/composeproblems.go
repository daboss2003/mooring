package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/daboss2003/mooring/internal/compose"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/git"
	"github.com/daboss2003/mooring/internal/gitstore"
	"github.com/daboss2003/mooring/internal/provision"
	"github.com/daboss2003/mooring/internal/provstore"
	"github.com/daboss2003/mooring/internal/safefs"
	"github.com/daboss2003/mooring/internal/yamldiag"
	"gopkg.in/yaml.v3"
)

// The record of what keeps an app's deployed version from running or deploying as it is.
//
// An app deployed by an earlier version whose stored definition breaks a rule this version enforces keeps
// running, and Mooring records it in <data_dir>/compose/<slug>/problems.json (next to its compose file;
// directory 0700, file 0600, written by the service), for the app page, `mooring doctor` and the error of
// every compose call for the app:
//
//   - blocked: the definition breaks a rule, and the app's compose file is missing or refused (it can't be
//     generated from the definition, it fails the compose validator, or its start-up move failed). Every
//     compose call that needs the file is refused; a stop works (by project name).
//   - next_deploy: the compose file is fine, but the definition breaks a rule a deploy checks: a deploy of
//     it, or a rollback to it, is refused.
//   - no_compose_file: no rule is broken, but the app has no compose file for another reason (its stored
//     definition fails its HMAC or doesn't parse, something in its run dir is in the way of a mount, the
//     file can't be written), or it has one but its env can't be handed to docker compose (its .env is
//     refused: a link, not a regular file, over 1 MiB, values too large once filled in; or a value an env
//     file can't carry). Reason says which, in a fixed sentence (never a value from a file; a refused .env
//     is named by its key). The same calls as for a blocked app are refused, until a deploy writes the file
//     or the env is fixed.
//
// The record is computed at every start (MigrateComposeFiles) and after every deploy (noteAppRules), from
// the app's stored, HMAC-verified definition, with the deploy's own checks. No record: no problem.

// AppRulesFile is the record's name in an app's compose directory.
const AppRulesFile = "problems.json"

// The record's kinds.
const (
	AppRulesBlocked       = "blocked"
	AppRulesNextDeploy    = "next_deploy"
	AppRulesNoComposeFile = "no_compose_file"
)

const (
	appRulesVersion     = 1
	appRulesMaxBytes    = 64 << 10 // a record is a few hundred bytes; this caps what a reader takes in
	appRulesMaxProblems = 20
	appRulesMaxRule     = 1000
	appRulesMaxPath     = 512
)

// The reasons of a no_compose_file record. Each is a fixed sentence: none carries a value from a file.
const (
	// AppRulesReasonKeyChange is the reason when the stored definition fails its HMAC, which is checked
	// under encryption_key only: it is signed with another key (serve signs again, at start, what verifies
	// under encryption_key_previous; until that pass completes, or for a version neither key signed, it
	// fails), or it was changed.
	AppRulesReasonKeyChange = "its stored definition fails its integrity check (it is not signed with encryption_key)"
	reasonTampered          = AppRulesReasonKeyChange
	reasonUnreadable        = "its stored definition can't be read by this version of Mooring"
	reasonNoDefinition      = "there is no stored definition of its deployed version"
	reasonRunDir            = "something in its app directory (a link, or a file where a directory goes, that a container may have left) is in the way of one of its mounts"
	reasonMissing           = "its compose file is missing"
	reasonReadPrefix        = "its compose file can't be read: "
	reasonWritePrefix       = "its compose file can't be written: "
	reasonSpecUnreadable    = "its stored spec (from before mooring.yaml) can't be read"
	reasonSpecOtherApp      = "its stored spec (from before mooring.yaml) names another app"
	// The reasons of an app whose env can't be handed to docker compose: the refusal follows (renderEnvFile's,
	// which names a file or a key, never a value).
	reasonDotEnvPrefix  = "its .env is refused: "
	reasonEnvFilePrefix = "its env file can't be written: "
	// The reasons of an app whose stored environment can't be read: too large to read (the store's own text
	// follows the prefix: sizes and what to do, no key or value), or reasonEnvStoreUnreadable for any other
	// cause (a database or decryption error, logged by envStoreReadProblem, never recorded).
	reasonEnvStorePrefix     = "its stored environment can't be read: "
	reasonEnvStoreUnreadable = reasonEnvStorePrefix + "a database or decryption error (the reason is in Mooring's log)"
)

// appRulesNotUpdated is the warning when the record can't be written or removed.
const appRulesNotUpdated = "app rules: the record of what keeps the app from running or deploying could not be updated"

// AppRules is the record (problems.json).
type AppRules struct {
	Version   int           `json:"version"`
	Kind      string        `json:"kind"`               // AppRulesBlocked, AppRulesNextDeploy or AppRulesNoComposeFile
	Source    string        `json:"source"`             // "git" (mooring.yaml) or "provisioned" (a stored spec from before mooring.yaml)
	File      string        `json:"file,omitempty"`     // the app's mooring file, for git apps
	Commit    string        `json:"commit,omitempty"`   // the deployed commit File was read at
	CheckedAt string        `json:"checked_at"`         // RFC 3339, UTC
	Problems  []RuleProblem `json:"problems,omitempty"` // the rules (blocked, next_deploy); the first is what a deploy prints first
	Reason    string        `json:"reason,omitempty"`   // why there is no compose file (no_compose_file only)
}

// RuleProblem is one rule the definition breaks.
type RuleProblem struct {
	Rule string `json:"rule"`           // as the deploy prints it
	Line int    `json:"line,omitempty"` // the line in File, 0 when it can't be located
	Path string `json:"path,omitempty"` // the key path in File ("spec.compose.services.web.volumes[1].source")
}

// Where is where p is: "mooring.yaml line 14 (spec.compose.services.web.volumes[1].source)", the key path
// alone when the line isn't known, "" when neither is.
func (p RuleProblem) Where(file string) string {
	switch {
	case p.Line > 0 && file != "" && p.Path != "":
		return fmt.Sprintf("%s line %d (%s)", file, p.Line, p.Path)
	case p.Line > 0 && file != "":
		return fmt.Sprintf("%s line %d", file, p.Line)
	case p.Path != "" && file != "":
		return p.Path + " in " + file
	}
	return p.Path
}

// KeyChangeReason reports whether r is an app with no compose file because its stored definition fails its
// integrity check (what a change of the master key does when the old key is not set as encryption_key_previous).
func (r AppRules) KeyChangeReason() bool {
	return r.Kind == AppRulesNoComposeFile && r.Reason == AppRulesReasonKeyChange
}

// SetupCaptureRule reports whether one of r's rules is about spec.setup.produces: a setup run then fails
// when it captures that file, whatever the compose file.
func (r AppRules) SetupCaptureRule() bool {
	for _, p := range r.Problems {
		if p.Path == "spec.setup.produces" || strings.HasPrefix(p.Path, "spec.setup.produces[") {
			return true
		}
	}
	return false
}

var (
	appRulesFileRe   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,255}$`)
	appRulesCommitRe = regexp.MustCompile(`^[0-9a-f]{40}$`)
	// appRulesKeyPathRe is a key path as Mooring's checks name one: schema keys, names (services, volumes,
	// env) and list indexes. Doctor prints it on a terminal, as root.
	appRulesKeyPathRe = regexp.MustCompile(`^[A-Za-z0-9_.\[\]-]*$`)
)

// DecodeAppRules reads a record and refuses anything Mooring doesn't write: another version, an unknown
// kind or source, a rule record without a problem or a no_compose_file one without a reason (or with
// problems), unknown fields, more than one value, text that isn't plain printable text, a key path with
// characters no key path has.
func DecodeAppRules(b []byte) (AppRules, error) {
	var r AppRules
	if len(b) > appRulesMaxBytes {
		return r, fmt.Errorf("larger than %d bytes", appRulesMaxBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return AppRules{}, fmt.Errorf("not a record: %v", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return AppRules{}, errors.New("more than one value")
	}
	switch {
	case r.Version != appRulesVersion:
		return AppRules{}, fmt.Errorf("version %d is not %d", r.Version, appRulesVersion)
	case r.Kind != AppRulesBlocked && r.Kind != AppRulesNextDeploy && r.Kind != AppRulesNoComposeFile:
		return AppRules{}, errors.New("kind must be blocked, next_deploy or no_compose_file")
	case r.Source != "git" && r.Source != "provisioned":
		return AppRules{}, errors.New("source must be git or provisioned")
	case r.File != "" && !appRulesFileRe.MatchString(r.File):
		return AppRules{}, errors.New("file is not a file name")
	case r.Commit != "" && !appRulesCommitRe.MatchString(r.Commit):
		return AppRules{}, errors.New("commit is not a full commit sha")
	case !plainLine(r.CheckedAt, 64):
		return AppRules{}, errors.New("checked_at is not plain text")
	case r.Kind == AppRulesNoComposeFile && (r.Reason == "" || !plainLine(r.Reason, appRulesMaxRule+len("…")) || len(r.Problems) != 0):
		return AppRules{}, errors.New("a no_compose_file record holds a reason and no problem")
	case r.Kind != AppRulesNoComposeFile && r.Reason != "":
		return AppRules{}, errors.New("only a no_compose_file record holds a reason")
	case r.Kind != AppRulesNoComposeFile && (len(r.Problems) == 0 || len(r.Problems) > appRulesMaxProblems):
		return AppRules{}, fmt.Errorf("it must hold 1 to %d problems", appRulesMaxProblems)
	}
	for i, p := range r.Problems {
		if p.Rule == "" || !plainLine(p.Rule, appRulesMaxRule+len("…")) || len(p.Path) > appRulesMaxPath || !appRulesKeyPathRe.MatchString(p.Path) || p.Line < 0 {
			return AppRules{}, fmt.Errorf("problem %d is not a rule, a line and a key path", i)
		}
	}
	return r, nil
}

// plainLine reports whether s is at most max bytes of valid UTF-8 holding printable characters and spaces
// only (no newline, no terminal escape, no bidi control).
func plainLine(s string, max int) bool {
	if len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r != ' ' && !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// plainText is s as one line of plain text, cut to max bytes: what plainLine accepts. A rule can quote a
// bind source from mooring.yaml as written, which doctor prints on a terminal.
func plainText(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == ' ', unicode.IsPrint(r):
			return r
		case r == '\n' || r == '\t' || r == '\r':
			return ' '
		}
		return '?'
	}, strings.ToValidUTF8(s, "?"))
	if len(s) <= max {
		return s
	}
	n := max
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

// appRulesPath is slug's record, next to its compose file.
func (s *Server) appRulesPath(slug string) (string, error) {
	f, err := s.composeFile(slug)
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(f), AppRulesFile), nil
}

// readAppRules reads slug's record; ok=false when there is none, or it can't be read or isn't a record.
// No link is followed.
func (s *Server) readAppRules(slug string) (AppRules, bool) {
	if _, err := s.appRulesPath(slug); err != nil {
		return AppRules{}, false
	}
	f, err := safefs.Open(filepath.Clean(s.composeRoot()), slug+"/"+AppRulesFile)
	if err != nil {
		return AppRules{}, false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, appRulesMaxBytes+1))
	if err != nil {
		return AppRules{}, false
	}
	rec, err := DecodeAppRules(b)
	return rec, err == nil
}

// writeAppRules writes rec as slug's record, the way the compose file is written (writeComposeDirFile). The
// docker slot isn't needed: no docker call reads the record.
func (s *Server) writeAppRules(slug string, rec *AppRules) error {
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	if _, err := DecodeAppRules(data); err != nil {
		return fmt.Errorf("the record would not read back: %w", err)
	}
	return s.writeComposeDirFile(slug, AppRulesFile, append(data, '\n'))
}

// removeAppRules removes slug's record; none is fine. A link there is refused and kept.
func (s *Server) removeAppRules(slug string) error {
	if _, err := s.appRulesPath(slug); err != nil {
		return nil
	}
	root := filepath.Clean(s.composeRoot())
	err := safefs.Remove(root, slug+"/"+AppRulesFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return ComposeDirError(root, err)
}

// noteAppRules recomputes slug's record from its deployed definition and writes it, or removes it when the
// app breaks no rule and has its compose file. Called at start (MigrateComposeFiles) and after every deploy.
// The caller holds s.gitDeploy, as every writer of an app's compose file does.
func (s *Server) noteAppRules(ctx context.Context, slug string) {
	rec, known := s.appRules(ctx, slug)
	s.saveAppRules(slug, rec, known)
}

// appRules is slug's record (nil: none): from its deployed definition for a git app, its stored spec for a
// legacy provisioned app, none for a project in neither store. known=false: a store couldn't be read.
func (s *Server) appRules(ctx context.Context, slug string) (_ *AppRules, known bool) {
	if s.gitStore != nil {
		cfg, ok, err := s.gitStore.Get(ctx, slug)
		if err != nil {
			return nil, false
		}
		if ok {
			return s.gitAppRules(ctx, cfg)
		}
	}
	if s.provStore != nil {
		a, ok, err := s.provStore.Get(slug)
		if err != nil {
			return nil, false
		}
		if ok {
			return s.legacyAppRules(a)
		}
	}
	return nil, true
}

// saveAppRules writes rec as slug's record, or removes the record when rec is nil. known=false (the
// definition couldn't be read for a reason that may pass) leaves the record as it is.
func (s *Server) saveAppRules(slug string, rec *AppRules, known bool) {
	if !known {
		return
	}
	var err error
	if rec == nil {
		err = s.removeAppRules(slug)
	} else {
		err = s.writeAppRules(slug, rec)
	}
	if err != nil {
		s.log.Warn(appRulesNotUpdated, "app", slug, "err", err)
	}
}

// gitAppRules is a git app's record (nil: none). known=false: its deployed definition couldn't be read for a
// reason that may pass (the database). A deployed definition that fails its HMAC, doesn't parse or isn't
// there is no broken rule: a no_compose_file record when the app has no compose file, else none.
func (s *Server) gitAppRules(ctx context.Context, cfg gitstore.Config) (_ *AppRules, known bool) {
	slug := cfg.Project
	if cfg.DeployedCommit == "" || s.cfg.IsProtectedProject(slug) {
		return nil, true
	}
	file := cfg.MooringFile
	if file == "" {
		file = "mooring.yaml"
	}
	def, commit, err := s.deployedDefinition(slug)
	if err != nil {
		var d *yamldiag.Diagnostics
		switch {
		case errors.Is(err, definition.ErrTampered):
			return s.noComposeFileRecord(slug, "git", file, fixedReason(reasonTampered)), true
		case errors.As(err, &d):
			return s.noComposeFileRecord(slug, "git", file, fixedReason(reasonUnreadable)), true
		}
		return nil, false
	}
	if def == nil {
		return s.noComposeFileRecord(slug, "git", file, fixedReason(reasonNoDefinition)), true
	}
	fileCommit := commit
	if fileCommit == "" {
		fileCommit = cfg.DeployedCommit
	}
	repo := s.existingRepo(slug)

	defProbs := definitionRuleProblems(def, file)
	env := mergeEnv(compose.Env{}, s.storeEnv(slug))
	if repo != nil && isFullSha40(fileCommit) {
		env = s.repoComposeEnv(ctx, repo, fileCommit, cfg)
	}
	// Generated as the deploy and the migration generate it (deployedCompose).
	cdef, _ := s.composeDef(def)
	var compProbs []RuleProblem
	b, gerr := definition.ComposeBytesAt(cdef, commit)
	if gerr != nil {
		compProbs = []RuleProblem{{Rule: "the compose can't be generated: " + gerr.Error()}}
	} else {
		compProbs = s.composeRuleProblems(slug, b, env, cdef)
	}
	problems := mergeRuleProblems(defProbs, compProbs)
	if len(problems) == 0 {
		if rec := s.noComposeFileRecord(slug, "git", file, func() string { return s.composeGapReason(slug, b, env) }); rec != nil {
			return rec, true
		}
		return s.envRefusedRecord(slug, "git", file), true
	}
	if repo != nil {
		locateRuleLines(ctx, repo, fileCommit, file, problems)
	}
	rec := &AppRules{Version: appRulesVersion, Kind: AppRulesNextDeploy, Source: "git", File: file, Problems: problems}
	if appRulesCommitRe.MatchString(fileCommit) {
		rec.Commit = fileCommit
	}
	// Intentional: the kind follows the compose file as it is (what every compose call reads), the problems
	// follow the deployed definition. After a deploy that failed once the new release had started, the file is
	// that release's while the definition is still the one deployed before: the record then says that version
	// can't be deployed again, which is true, and a deploy of a commit that fixes it clears the record.
	if s.composeFileRefused(slug) {
		rec.Kind = AppRulesBlocked
	} else if envRec := s.envRefusedRecord(slug, "git", file); envRec != nil {
		// Intentional: an env that can't be handed to compose wins over the rules a next deploy refuses. The
		// app can't be started now, which a next_deploy record would deny; the rules come back in the record
		// once the env is fixed (the next start or deploy).
		return envRec, true
	}
	return rec.finish(), true
}

// legacyAppRules is a legacy provisioned app's record: its compose, generated from the stored spec as
// legacyProvisionCompose does, against the compose validator; or why it has no compose file.
func (s *Server) legacyAppRules(a provstore.App) (_ *AppRules, known bool) {
	if s.cfg.IsProtectedProject(a.Slug) {
		return nil, true
	}
	var spec provision.Spec
	if err := json.Unmarshal([]byte(a.SpecJSON), &spec); err != nil {
		return s.legacyNoComposeFile(a.Slug, fixedReason(reasonSpecUnreadable)), true
	}
	if spec.Slug != a.Slug {
		return s.legacyNoComposeFile(a.Slug, fixedReason(reasonSpecOtherApp)), true
	}
	var problems []RuleProblem
	b, err := provision.Generate(spec)
	capp, cerr := s.composeApp(a.Slug, nil)
	if cerr != nil {
		return nil, true
	}
	env := s.composeEnv(capp)
	if err != nil {
		problems = []RuleProblem{{Rule: "the compose can't be generated from the stored spec: " + err.Error()}}
	} else {
		problems = s.composeRuleProblems(a.Slug, b, env, nil)
	}
	if len(problems) == 0 {
		if rec := s.legacyNoComposeFile(a.Slug, func() string { return s.composeGapReason(a.Slug, b, env) }); rec != nil {
			return rec, true
		}
		return s.envRefusedRecord(a.Slug, "provisioned", ""), true
	}
	rec := &AppRules{Version: appRulesVersion, Kind: AppRulesNextDeploy, Source: "provisioned", Problems: problems}
	if s.composeFileRefused(a.Slug) {
		rec.Kind = AppRulesBlocked
	} else if envRec := s.envRefusedRecord(a.Slug, "provisioned", ""); envRec != nil {
		return envRec, true // as for a git app (gitAppRules)
	}
	return rec.finish(), true
}

// legacyNoComposeFile is noComposeFileRecord for a legacy provisioned app that was deployed (its old compose
// file is still in its run dir: the start-up move removes it only once the new file is written).
func (s *Server) legacyNoComposeFile(slug string, reason func() string) *AppRules {
	if _, err := os.Lstat(s.legacyComposePath(slug)); err != nil {
		return nil // never deployed, or moved already
	}
	return s.noComposeFileRecord(slug, "provisioned", "", reason)
}

// noComposeFileRecord is the no_compose_file record of a deployed app (nil when its compose file is there):
// reason is asked only then.
func (s *Server) noComposeFileRecord(slug, source, file string, reason func() string) *AppRules {
	if _, err := s.readOwnComposeFile(slug); err == nil {
		return nil
	}
	rec := &AppRules{Version: appRulesVersion, Kind: AppRulesNoComposeFile, Source: source, Reason: reason()}
	if source == "git" {
		rec.File = file
	}
	return rec.finish()
}

// envRefusedRecord is the no_compose_file record of an app that has its compose file but whose env renderEnvFile
// refuses to hand to docker compose (its .env, as the next compose call reads it), so that every compose call
// but a stop fails; nil when its env is fine or it has no compose file (noComposeFileRecord says that).
func (s *Server) envRefusedRecord(slug, source, file string) *AppRules {
	if _, err := s.readOwnComposeFile(slug); err != nil {
		return nil
	}
	capp, err := s.composeApp(slug, nil)
	if err != nil {
		return nil
	}
	_, _, _, err = s.envFileContent(capp, s.composeEnv(capp))
	if err == nil {
		return nil
	}
	var reason string
	switch {
	case errors.Is(err, errEnvStoreUnreadable) && err.Error() == envStoreUnreadableText:
		reason = reasonEnvStoreUnreadable
	case errors.Is(err, errEnvStoreUnreadable):
		reason = reasonEnvStorePrefix + err.Error() // too large to read: the store's text
	case errors.Is(err, errDotEnvUnsafe):
		reason = reasonDotEnvPrefix + err.Error()
	default:
		reason = reasonEnvFilePrefix + err.Error()
	}
	rec := &AppRules{Version: appRulesVersion, Kind: AppRulesNoComposeFile, Source: source, Reason: strings.TrimSuffix(reason, ".")}
	if source == "git" {
		rec.File = file
	}
	return rec.finish()
}

// EnvRefused reports whether r is an app whose env can't be handed to docker compose (envRefusedRecord): its
// .env is refused (DotEnvRefused), its stored environment can't be read (EnvStoreUnreadable), or its env file
// can't be written.
func (r AppRules) EnvRefused() bool {
	return r.DotEnvRefused() || r.EnvStoreUnreadable() || r.Kind == AppRulesNoComposeFile && strings.HasPrefix(r.Reason, reasonEnvFilePrefix)
}

// DotEnvRefused reports whether r is an app whose .env renderEnvFile refuses.
func (r AppRules) DotEnvRefused() bool {
	return r.Kind == AppRulesNoComposeFile && strings.HasPrefix(r.Reason, reasonDotEnvPrefix)
}

// EnvStoreUnreadable reports whether r is an app whose stored environment Mooring can't read (too large to
// read, or a database or decryption error).
func (r AppRules) EnvStoreUnreadable() bool {
	return r.Kind == AppRulesNoComposeFile && strings.HasPrefix(r.Reason, reasonEnvStorePrefix)
}

// envStoreTooLarge reports whether r is an app whose stored environment is too large to read.
func (r AppRules) envStoreTooLarge() bool {
	return r.EnvStoreUnreadable() && r.Reason != reasonEnvStoreUnreadable
}

// NoComposeFileFix is what fixes a no_compose_file record, as a compose call's error and doctor say it: for an
// app whose env is refused, the app's .env or its variables (each compose call, and the record at the next
// start or deploy, checks the env again; a deploy alone doesn't fix it); for one whose stored environment
// can't be read, a rollback of it, or the database and the master key; otherwise a deploy, which writes the
// compose file.
func (r AppRules) NoComposeFileFix() string {
	switch {
	case r.envStoreTooLarge():
		return "roll the app's environment back to an earlier, smaller version on its Environment page; the next start or deploy checks it again"
	case r.EnvStoreUnreadable():
		return "roll the app's environment back on its Environment page, or check the database and the master key (encryption_key); the reason is in Mooring's log; the next start or deploy checks it again"
	case r.DotEnvRefused():
		return "fix the app's .env as the reason says, or add the app's variables on its Environment page; the next start or deploy checks it again"
	case r.EnvRefused():
		return "fix what the reason names, in the app's .env or in its variables on its Environment page; the next start or deploy checks it again"
	}
	return "deploy it again (a deploy writes its compose file)"
}

// fixedReason is a reason that needs nothing computed.
func fixedReason(r string) func() string { return func() string { return r } }

// composeGapReason is why slug has no usable compose file when its definition breaks no rule and b, its
// compose generated from it (nil when it can't be), passes the validator in an empty directory: the file is
// there but can't be read, or the validator refuses b in the app's run dir (something left there is in the
// way of a mount), or it is just missing.
func (s *Server) composeGapReason(slug string, b []byte, env compose.Env) string {
	if _, err := s.readOwnComposeFile(slug); err != nil && !errors.Is(err, errNoComposeFile) {
		return reasonReadPrefix + err.Error()
	}
	if b != nil {
		res := compose.ValidateBytes(b, env, filepath.Clean(s.appRunDir(slug)), s.composeOptions())
		if res.Refused(s.cfg.ComposeValidation.Mode == "review") {
			return reasonRunDir
		}
	}
	return reasonMissing
}

// finish caps the problems, makes their text plain and stamps the time. A key path with characters no key
// path has is dropped with its line.
func (r *AppRules) finish() *AppRules {
	if len(r.Problems) > appRulesMaxProblems {
		r.Problems = r.Problems[:appRulesMaxProblems]
	}
	for i := range r.Problems {
		r.Problems[i].Rule = plainText(r.Problems[i].Rule, appRulesMaxRule)
		if p := r.Problems[i].Path; len(p) > appRulesMaxPath || !appRulesKeyPathRe.MatchString(p) {
			r.Problems[i].Path, r.Problems[i].Line = "", 0
		}
	}
	r.Reason = plainText(r.Reason, appRulesMaxRule)
	r.CheckedAt = time.Now().UTC().Format(time.RFC3339)
	return r
}

// existingRepo opens slug's git object store when there is one (git.Open would create it).
func (s *Server) existingRepo(slug string) *git.Repo {
	dir := s.gitObjectDir(slug)
	if fi, err := os.Lstat(filepath.Join(dir, "HEAD")); err != nil || !fi.Mode().IsRegular() {
		return nil
	}
	repo, err := git.Open(dir)
	if err != nil {
		return nil
	}
	return repo
}

// definitionRuleProblems is every rule a deploy of def refuses it for, in the deploy's order: ParseNamed's
// rules for new input, then ValidateForSubmit, each with its key path when it has one. A deploy prints the
// first.
func definitionRuleProblems(def *definition.Definition, file string) []RuleProblem {
	canon, err := definition.Canonical(def)
	if err != nil {
		return nil
	}
	// Intentional: ParseNamed on Mooring's canonical, not on the committed file. The stored definition is
	// the HMAC-verified one; the file is only read for the line of the key path (locateRuleLines).
	var diag *yamldiag.Diagnostics
	if _, perr := definition.ParseNamed(canon, file); perr != nil {
		if !errors.As(perr, &diag) || len(ruleProblemsFrom(diag, nil)) == 0 {
			diag = &yamldiag.Diagnostics{Problems: []yamldiag.Problem{{Msg: perr.Error()}}}
		}
	}
	return ruleProblemsFrom(diag, definition.ValidateForSubmit(def))
}

// ruleProblemsFrom is the problems of a ParseNamed refusal (d, nil when it passed) followed by the
// ValidateForSubmit error, unless that one is a problem d has already (ValidateForSubmit runs the same rules
// for new input first).
func ruleProblemsFrom(d *yamldiag.Diagnostics, submitErr error) []RuleProblem {
	var out []RuleProblem
	seen := map[string]bool{}
	if d != nil {
		for _, p := range d.Problems {
			if p.Msg == "" {
				continue
			}
			path := p.Path
			if p.Kind != yamldiag.KindSemantic {
				path = ""
			}
			out = append(out, RuleProblem{Rule: p.Msg, Path: path})
			seen[p.Msg] = true
		}
	}
	if submitErr != nil && !seen[submitErr.Error()] {
		out = append(out, RuleProblem{Rule: submitErr.Error()})
	}
	return out
}

// composeRuleProblems is what the compose validator refuses in b, slug's compose generated from def (nil for
// a legacy spec), each finding with the key path in mooring.yaml it comes from. In review mode only the Hard
// findings, which it doesn't waive; the others only warn.
func (s *Server) composeRuleProblems(slug string, b []byte, env compose.Env, def *definition.Definition) []RuleProblem {
	review := s.cfg.ComposeValidation.Mode == "review"
	// Intentional: judged in an empty directory, not the app's run dir. A finding is then about the
	// definition itself, never about what a container left in the run dir (a link out of it): that is no
	// rule mooring.yaml breaks (composeGapReason says it when it keeps the app from its compose file). Bind
	// sources are relative (provision refuses any other), so every other finding is the same in both.
	dir, err := os.MkdirTemp("", "mooring-rules-")
	if err != nil {
		dir = filepath.Clean(s.appRunDir(slug))
	} else {
		defer os.RemoveAll(dir)
	}
	res := compose.ValidateBytes(b, env, dir, s.composeOptions())
	res.SortViolations()
	refusing := res.Refusing(review)
	out := make([]RuleProblem, 0, len(refusing))
	for _, v := range refusing {
		rule := v.Message
		if v.Service != "" {
			rule = fmt.Sprintf("service %q: %s", v.Service, v.Message)
		}
		out = append(out, RuleProblem{Rule: rule, Path: composeFindingPath(b, v, def)})
	}
	return out
}

// composeFileRefused reports whether slug's compose calls are refused now: its compose file is missing or
// unreadable, or the compose validator refuses it (the lifecycle's own check, validateAppCompose: in review
// mode only a Hard finding).
func (s *Server) composeFileRefused(slug string) bool {
	if _, err := s.readOwnComposeFile(slug); err != nil {
		return true
	}
	env := compose.Env{}
	if capp, err := s.composeApp(slug, nil); err == nil {
		env = s.composeEnv(capp)
	}
	// Without a compose target validateAppCompose has a finding of its own for it: a refusal outside review mode.
	return s.validateAppCompose(slug, env).Refused(s.cfg.ComposeValidation.Mode == "review")
}

// mergeRuleProblems orders a deploy's definition problems (def) and the compose validator's (comp) as the
// deploy meets them: every definition problem first, in its own order (the deploy checks the definition
// before it generates the compose), then the compose findings that aren't about an entry a definition
// problem is about (the same volumes[i] or ports[i]: that is one problem, in mooring.yaml's words).
func mergeRuleProblems(def, comp []RuleProblem) []RuleProblem {
	out := append([]RuleProblem(nil), def...)
	for _, c := range comp {
		if !sameEntry(c.Path, def) {
			out = append(out, c)
		}
	}
	return out
}

// sameEntry reports whether a definition problem in def is about the list entry the key path p is in
// ("spec.compose.services.web.volumes[1]" for "…volumes[1].source"). A path in no list entry (a whole
// service) matches only itself.
func sameEntry(p string, def []RuleProblem) bool {
	if p == "" {
		return false
	}
	entry := p
	if i := strings.LastIndex(p, "]"); i >= 0 {
		entry = p[:i+1]
	}
	for _, d := range def {
		switch {
		case d.Path == "":
		case d.Path == p, d.Path == entry:
			return true
		case entry != p && (strings.HasPrefix(d.Path, entry+".") || strings.HasPrefix(d.Path, entry+"[")):
			return true
		}
	}
	return false
}

// composeFindingPath is the key path in mooring.yaml a compose finding comes from, "" when it can't be
// told. The generator writes a service's volumes as def's volumes, then its config, secret and certificate
// file mounts, and its ports as def's published ports, then its forward: kernel l4_routes
// (definition.toProvisionSpec), each entry on its own line.
func composeFindingPath(b []byte, v compose.Violation, def *definition.Definition) string {
	if def == nil || v.Service == "" {
		return ""
	}
	svc, ok := def.Spec.Compose.Services[v.Service]
	if !ok {
		return ""
	}
	base := "spec.compose.services." + v.Service
	switch v.Key {
	case "volumes", "ports":
	case "build":
		return base + ".build"
	default:
		return base
	}
	i := composeEntryIndex(b, v.Service, v.Key, v.Line)
	if i < 0 {
		return base
	}
	if v.Key == "volumes" {
		if i < len(svc.Volumes) {
			return fmt.Sprintf("%s.volumes[%d].%s", base, i, volumeFindingKey(v.Message, svc.Volumes[i]))
		}
		i -= len(svc.Volumes)
		if i < len(svc.ConfigFiles) {
			return fmt.Sprintf("%s.config_files[%d].mount", base, i)
		}
		i -= len(svc.ConfigFiles)
		if i < len(svc.SecretFiles) {
			return fmt.Sprintf("%s.secret_files[%d]", base, i)
		}
		i -= len(svc.SecretFiles)
		if i < len(svc.CertBindings) {
			return fmt.Sprintf("%s.cert_bindings[%d].mount", base, i)
		}
		return base
	}
	k := 0
	for j, p := range svc.Ports {
		if !p.Publish {
			continue
		}
		if k == i {
			return fmt.Sprintf("%s.ports[%d]", base, j)
		}
		k++
	}
	for j, r := range def.Spec.Edge.L4Routes {
		if !r.Kernel() || r.Service != v.Service {
			continue
		}
		if k == i {
			return fmt.Sprintf("spec.edge.l4_routes[%d].listen", j)
		}
		k++
	}
	return base
}

// volumeFindingKey is the key of vol (one of def's volumes) a compose finding msg about its entry is about:
// "target", or "name" / "source" (what the entry's left side is written from). The generator writes the
// entry on one line ("./<source>:<target>[:ro]" or "<name>:<target>[:ro]"), so the finding's line can't
// tell; the validator's messages can: one about the target says so, and one about the whole entry (a $ that
// compose reads as a variable, a ':' too many, a mode) is about the side holding that character.
func volumeFindingKey(msg string, vol definition.Volume) string {
	left, leftVal := "source", vol.Source
	if vol.Name != "" {
		left, leftVal = "name", vol.Name
	}
	switch {
	case strings.HasPrefix(msg, "a volume target "):
		return "target"
	case !strings.HasPrefix(msg, "volume entry "):
		return left
	case strings.Contains(msg, "contains $"):
		if strings.Contains(vol.Target, "$") && !strings.Contains(leftVal, "$") {
			return "target"
		}
	case strings.Contains(msg, "a one-letter name"):
	case strings.Contains(vol.Target, ":") && !strings.Contains(leftVal, ":"), vol.Target == "" && leftVal != "":
		return "target"
	}
	return left
}

// composeEntryIndex is the index of the entry on line in services.<svc>.<key> of the compose b, -1 when
// there is none.
func composeEntryIndex(b []byte, svc, key string, line int) int {
	var doc yaml.Node
	if line <= 0 || yaml.Unmarshal(b, &doc) != nil || len(doc.Content) == 0 {
		return -1
	}
	n := mappingValue(mappingValue(mappingValue(doc.Content[0], "services"), svc), key)
	if n == nil || n.Kind != yaml.SequenceNode {
		return -1
	}
	for i, e := range n.Content {
		if e.Line == line {
			return i
		}
	}
	return -1
}

func mappingValue(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

// locateRuleLines fills in each problem's line in the app's mooring file at commit: the line of its key
// path. Only positions are taken from the file, never its text (it can hold env values).
func locateRuleLines(ctx context.Context, repo *git.Repo, commit, file string, problems []RuleProblem) {
	if !isFullSha40(commit) {
		return
	}
	b, err := repo.CatFile(ctx, commit, file)
	if err != nil {
		return
	}
	ix, err := yamldiag.NewIndex(b)
	if err != nil {
		return
	}
	for i := range problems {
		if problems[i].Path == "" {
			continue
		}
		// Only a path that is in the file: the nearest parent's line would point at the wrong key.
		if pos, ok := ix.Pos(problems[i].Path); ok && pos.Line > 0 {
			problems[i].Line = pos.Line
		}
	}
}

// subject is what breaks the rule, as messages name it: "its deployed mooring.yaml" or the legacy spec.
func (r AppRules) subject() string {
	if r.Source == "provisioned" {
		return "its stored spec (from before mooring.yaml)"
	}
	return "its deployed " + r.file()
}

func (r AppRules) file() string {
	if r.File == "" {
		return "mooring.yaml"
	}
	return r.File
}

// until is when a blocked app's refusals end.
func (r AppRules) until() string {
	if r.Source == "provisioned" {
		return "the app is deployed from a mooring.yaml that passes"
	}
	return r.file() + " is fixed and deployed"
}

// commitText is " (commit abc1234)" for a record that names its deployed commit, else "".
func (r AppRules) commitText() string {
	if r.Commit == "" {
		return ""
	}
	return " (commit " + shortSha(r.Commit) + ")"
}

// refusedText is the error of a compose call for an app with a blocked record: the first rule, where it is,
// what to do.
func (r AppRules) refusedText() string {
	p := r.Problems[0]
	var b strings.Builder
	if r.Source == "provisioned" {
		b.WriteString("this app's stored spec (from before mooring.yaml) breaks a rule this version of Mooring enforces")
	} else {
		b.WriteString("this app's deployed " + r.file() + " breaks a rule this version of Mooring enforces")
	}
	if w := p.Where(r.fileIfGit()); w != "" {
		b.WriteString(", at " + w)
	}
	b.WriteString(": " + p.Rule + ". ")
	if r.Source == "provisioned" {
		b.WriteString("Deploy the app from a mooring.yaml that passes; stop still works")
	} else {
		b.WriteString("Fix " + r.file() + " and deploy it; stop still works")
	}
	return b.String()
}

// noComposeFileText is the error of a compose call for an app with a no_compose_file record.
func (r AppRules) noComposeFileText() string {
	fix := r.NoComposeFileFix()
	return "this app can't be started or restarted: " + r.Reason + ". " + strings.ToUpper(fix[:1]) + fix[1:] + "; stop still works"
}

func (r AppRules) fileIfGit() string {
	if r.Source == "provisioned" {
		return ""
	}
	return r.file()
}

// noComposeFileError is the error of a compose call for an app whose compose file isn't there. It says
// which case that is; errors.Is(err, errNoComposeFile) holds.
type noComposeFileError struct{ msg string }

func (e *noComposeFileError) Error() string        { return e.msg }
func (e *noComposeFileError) Is(target error) bool { return target == errNoComposeFile }

// missingComposeError is the error for slug's missing compose file: (a) its deployed definition breaks a
// rule (a blocked record), (a') it has none for another reason (a no_compose_file record), (b) an app Mooring
// deploys that this version hasn't deployed yet, (c) a compose project Mooring didn't deploy.
func (s *Server) missingComposeError(slug string) error {
	if rec, ok := s.readAppRules(slug); ok {
		switch rec.Kind {
		case AppRulesBlocked:
			return &noComposeFileError{msg: rec.refusedText()}
		case AppRulesNoComposeFile:
			return &noComposeFileError{msg: rec.noComposeFileText()}
		}
	}
	if s.deploysApp(slug) {
		return &noComposeFileError{msg: "this app has no compose file yet: this version of Mooring has not deployed it. Deploy it (every deploy writes the file); stop still works"}
	}
	return &noComposeFileError{msg: "Mooring didn't deploy this app, so it can't start, restart or redeploy it: there is no compose file Mooring generated for it; stop still works"}
}

// deploysApp reports whether slug is an app Mooring deploys: a connected repository or a legacy provisioned
// app. A store that can't be read counts as yes (the advice to deploy is the safe one).
func (s *Server) deploysApp(slug string) bool {
	if s.gitStore != nil {
		// Intentional: a context of its own, bounded by lifecycleAfterWait. This runs inside compose calls (a
		// missing compose file's error), some made with the gitDeploy gate or the docker slot held, and none
		// passes a context down to here.
		ctx, cancel := context.WithTimeout(context.Background(), lifecycleAfterWait)
		_, ok, err := s.gitStore.Get(ctx, slug)
		cancel()
		if err != nil || ok {
			return true
		}
	}
	if s.provStore != nil {
		if _, ok, err := s.provStore.Get(slug); err != nil || ok {
			return true
		}
	}
	return false
}

// nextDeployRefused is what a next_deploy record refuses, as the start-up line says it.
func (r AppRules) nextDeployRefused() string {
	if r.Source == "provisioned" {
		return "a deploy of its stored spec is refused"
	}
	out := "a deploy of this commit" + r.commitText() + ", or a rollback to it, is refused"
	if r.SetupCaptureRule() {
		out += ", and a setup run fails when it captures the file a setup.produces entry names"
	}
	return out
}

// logAppRules is the start-up line of an app with a record: ERROR for an app that can't be started (blocked,
// no compose file), WARN for a next_deploy one, each with the first rule and where it is, or the reason.
// detail is why the compose file couldn't be generated again at start, when it couldn't.
func (s *Server) logAppRules(slug string, rec *AppRules, detail string) {
	if rec.Kind == AppRulesNoComposeFile {
		attrs := []any{"app", slug}
		if detail != "" {
			attrs = append(attrs, "detail", detail)
		}
		until := "it is deployed again"
		switch {
		case strings.HasPrefix(rec.Reason, reasonDotEnvPrefix):
			until = "its .env is fixed"
		case rec.EnvStoreUnreadable():
			until = "Mooring can read its stored environment"
		case rec.EnvRefused():
			until = "its variables are fixed"
		}
		s.log.Error("app can't be started or restarted: "+rec.Reason+"; its containers keep running and stop works; "+refusedWithoutComposeFile+" are refused until "+until, attrs...)
		return
	}
	p := rec.Problems[0]
	attrs := []any{"app", slug, "rule", p.Rule}
	if w := p.Where(rec.fileIfGit()); w != "" {
		attrs = append(attrs, "where", w)
	}
	if len(rec.Problems) > 1 {
		attrs = append(attrs, "problems", len(rec.Problems))
	}
	if rec.Kind == AppRulesBlocked {
		s.log.Error("app can't be started or restarted: "+rec.subject()+" breaks a rule this version of Mooring enforces; its containers keep running and stop works; "+refusedWithoutComposeFile+" are refused until "+rec.until(), attrs...)
		return
	}
	until := "a commit that fixes " + rec.file() + " is deployed"
	if rec.Source == "provisioned" {
		until = "the app is deployed from a mooring.yaml that passes"
	}
	s.log.Warn("app's deployed version can't be deployed again: "+rec.subject()+" breaks a rule this version of Mooring enforces; the app keeps running, and start, stop, restart, redeploy, scaling, self-healing, scheduled tasks and certificate renewals work; "+rec.nextDeployRefused()+" until "+until, attrs...)
}

// appRulesView is the app page's notice of the app's record (nil: none).
type appRulesView struct {
	Blocked       bool // blocked or no_compose_file: the app can't be started
	NoComposeFile bool
	Reason        string // no_compose_file
	DotEnv        bool   // no_compose_file: the app's .env is refused
	EnvStore      bool   // no_compose_file: the app's stored environment can't be read
	StoreTooLarge bool   // EnvStore, because it is too large to read
	EnvFile       bool   // no_compose_file: the app's env file can't be written
	KeyChange     bool   // no_compose_file after a change of the master key
	Provisioned   bool
	File          string
	Commit        string // the deployed commit, short ("" when not recorded)
	SetupCaptures bool   // a rule is about spec.setup.produces
	Problems      []appRuleLine
	CheckedAt     int64
}

type appRuleLine struct{ Rule, Where string }

func (s *Server) appRulesView(slug string) *appRulesView {
	rec, ok := s.readAppRules(slug)
	if !ok {
		return nil
	}
	v := &appRulesView{Blocked: rec.Kind != AppRulesNextDeploy, NoComposeFile: rec.Kind == AppRulesNoComposeFile, Reason: rec.Reason,
		DotEnv: rec.DotEnvRefused(), EnvStore: rec.EnvStoreUnreadable(), StoreTooLarge: rec.envStoreTooLarge(),
		EnvFile:   rec.EnvRefused() && !rec.DotEnvRefused() && !rec.EnvStoreUnreadable(),
		KeyChange: rec.KeyChangeReason(), Provisioned: rec.Source == "provisioned", File: rec.file(), SetupCaptures: rec.SetupCaptureRule()}
	if rec.Commit != "" {
		v.Commit = shortSha(rec.Commit)
	}
	if t, err := time.Parse(time.RFC3339, rec.CheckedAt); err == nil {
		v.CheckedAt = t.Unix()
	}
	for _, p := range rec.Problems {
		v.Problems = append(v.Problems, appRuleLine{Rule: p.Rule, Where: p.Where(rec.fileIfGit())})
	}
	return v
}
