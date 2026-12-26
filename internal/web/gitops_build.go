package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/daboss2003/mooring/internal/builder"
	"github.com/daboss2003/mooring/internal/cfgfile"
	"github.com/daboss2003/mooring/internal/cfgstore"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/git"
	"github.com/daboss2003/mooring/internal/safefs"
	"github.com/daboss2003/mooring/internal/secret"
	"github.com/daboss2003/mooring/internal/secretgen"
	"github.com/daboss2003/mooring/internal/yamldiag"
)

// configBindingResolver resolves {{hm.KEY}} tokens in one config file against its
// explicit bindings (the superset model). A binding is a literal, or a reference to:
//   - secret: an encrypted secret value (marks the file secret-bearing)
//   - env:    the SAME service's env value (literal, or secret-backed → secret-bearing)
//   - app:    a safe app field (currently `slug`)
//   - cert:   the CONTAINER path to a same-service cert binding's tls.crt|key|ca
//
// Unknown keys fail closed (cfgfile.ErrUnknownBinding). The cert path is the mount the
// cert dir is bind-mounted at (what the container sees), never a host path. What the bindings fill into
// one file is bounded (boundedResolver). The app's env store is read once for the file (envSnapshot).
func (s *Server) configBindingResolver(project, service string, svc definition.Service, bindings map[string]definition.Binding) cfgfile.Resolver {
	return s.configFileResolver(s.newEnvSnapshot(project), project, service, svc, bindings)
}

// configFileResolver is configBindingResolver reading the store through snap, which several files can
// share.
func (s *Server) configFileResolver(snap *envSnapshot, project, service string, svc definition.Service, bindings map[string]definition.Binding) cfgfile.Resolver {
	return boundedResolver(s.configBindingValues(snap, project, service, svc, bindings))
}

// envSnapshot is an app's env store read once, on first use: every read of the store decrypts and decodes
// all of it, and a config file can hold a {{hm.KEY}} token on every few bytes. For one deploy step; not
// safe for concurrent use.
type envSnapshot struct {
	s       *Server
	project string
	read    bool
	entries map[string]envstore.Entry
	err     error
	// onRead, when set, is handed the entries of the store's read, once, right after a read that succeeded.
	onRead func([]envstore.Entry)
}

func (s *Server) newEnvSnapshot(project string) *envSnapshot {
	return &envSnapshot{s: s, project: project}
}

// get is the store's entry for name: ok=false when the store has none, an error when the store can't be read.
func (e *envSnapshot) get(name string) (envstore.Entry, bool, error) {
	if !e.read {
		e.read = true
		if e.s.envStore == nil {
			e.err = errors.New("secret store unavailable")
		} else if cur, _, err := e.s.envStore.Current(e.project); err != nil {
			e.err = err
		} else {
			e.entries = make(map[string]envstore.Entry, len(cur))
			for _, en := range cur {
				e.entries[en.Key] = en
			}
			if e.onRead != nil {
				e.onRead(cur)
			}
		}
	}
	if e.err != nil {
		return envstore.Entry{}, false, e.err
	}
	en, ok := e.entries[name]
	return en, ok, nil
}

// maxBindingBytes bounds what the {{hm.KEY}} tokens of one config file fill in, all of them together.
// Each token inserts its binding's whole value, so a 1 MiB repository file naming a 500 KiB literal
// binding on every line would otherwise be a 60 GiB file, built in Mooring's memory.
const maxBindingBytes = 4 << 20

// maxManagedFile bounds Mooring's reads of the files it renders or writes into an app directory (config
// files, secret files, certificates): more than any of them can hold — a template of at most 10 MiB (a
// dashboard form; a repository file is at most 1 MiB) with at most maxBindingBytes filled in, a stored
// secret of at most 10 MiB.
const maxManagedFile = 16 << 20

var errBindingsTooLarge = fmt.Errorf("the values filled into the file come to more than %d MiB together; Mooring refuses a file that large", maxBindingBytes>>20)

// boundedResolver is r for one file, refusing once the values it has handed back come to more than
// maxBindingBytes.
func boundedResolver(r cfgfile.Resolver) cfgfile.Resolver {
	left := maxBindingBytes
	return func(key string) (string, bool, error) {
		v, secret, err := r(key)
		if err != nil {
			return v, secret, err
		}
		if left -= len(v); left < 0 {
			return "", false, errBindingsTooLarge
		}
		return v, secret, nil
	}
}

// configBindingValues is configBindingResolver without the bound.
func (s *Server) configBindingValues(snap *envSnapshot, project, service string, svc definition.Service, bindings map[string]definition.Binding) cfgfile.Resolver {
	certMount := map[string]string{}
	for _, cb := range svc.CertBindings {
		certMount[cb.Hostname] = cb.Mount
	}
	revealSecret := func(name, via string) (string, bool, error) {
		e, ok, err := snap.get(name)
		if err != nil {
			return "", false, err
		}
		if !ok {
			return "", false, fmt.Errorf("secret %q%s has no value — set it before deploying", name, via)
		}
		return e.Value.Reveal(), true, nil
	}
	return func(key string) (string, bool, error) {
		b, ok := bindings[key]
		if !ok {
			return "", false, cfgfile.ErrUnknownBinding
		}
		switch {
		case b.Secret != "":
			return revealSecret(b.Secret, "")
		case b.Env != "":
			ev, ok := svc.Env[b.Env]
			if !ok {
				return "", false, fmt.Errorf("env key %q is not set on service %q", b.Env, service)
			}
			if ev.Secret != "" {
				if ev.Optional {
					// An optional secret with no value is an empty env var; the file gets the same "".
					if _, ok, err := snap.get(ev.Secret); err == nil && !ok {
						return "", true, nil
					}
				}
				return revealSecret(ev.Secret, fmt.Sprintf(" (via env %q)", b.Env))
			}
			return ev.Value, false, nil // an empty literal is a legitimate value
		case b.App != "":
			if b.App == "slug" {
				return project, false, nil
			}
			return "", false, fmt.Errorf("app field %q is not available", b.App)
		case b.Cert != "":
			// Field is the last dot-segment (crt|key|ca); the hostname is the rest.
			i := strings.LastIndexByte(b.Cert, '.')
			if i <= 0 || i == len(b.Cert)-1 {
				return "", false, fmt.Errorf("cert source %q must be HOSTNAME.crt|key|ca", b.Cert)
			}
			host, field := b.Cert[:i], b.Cert[i+1:]
			mount, ok := certMount[host]
			if !ok {
				return "", false, fmt.Errorf("cert binding %q not defined on service %q", host, service)
			}
			fn := map[string]string{"crt": "tls.crt", "key": "tls.key", "ca": "tls.ca"}[field]
			if fn == "" {
				return "", false, fmt.Errorf("cert field %q must be crt|key|ca", field)
			}
			return path.Join(mount, fn), false, nil // container-visible path (read-only bind)
		default:
			return b.Value, false, nil
		}
	}
}

// refusedFile is the error for a mooring file the parser refused. Diagnostics name the file (and the
// line) themselves; any other error gets the file name in front, as before.
func refusedFile(file string, err error) error {
	var d *yamldiag.Diagnostics
	if errors.As(err, &d) && d.File != "" {
		return err
	}
	return fmt.Errorf("%s: %w", file, err)
}

// definitionDetail is the multi-line form of a refused definition — each problem's position, the
// offending line and a caret — for plain-text output (a 422 body, the deploy stream). "" when err
// has no located problem: its one line already says everything. The excerpt is the file's own text
// (hostile repo content): show it as text only, never as HTML.
func definitionDetail(err error) string {
	var d *yamldiag.Diagnostics
	if !errors.As(err, &d) {
		return ""
	}
	for _, p := range d.Problems {
		if p.Line > 0 {
			return strings.TrimRight(d.Terminal(), "\n")
		}
	}
	return ""
}

// loadRepoDefinition reads this app's mooring file at the pinned commit and parses it
// (Mooring generates the compose from it — the repo never supplies a compose). The file
// is mooring.yaml by default, or a variant (mooring.staging.yaml / mooring.prod.yaml)
// when the repo holds several and this app instance was connected to one of them. If the
// file is absent, it scaffolds a default from the repo's detected stack so "connect a
// repo" still works. The app's identity is its REGISTRATION slug (chosen at connect from
// the file's metadata.slug), so the parsed slug is overridden here — editing the file's
// slug afterwards can't rename or hijack the app.
func (s *Server) loadRepoDefinition(ctx context.Context, repo *git.Repo, sha, slug, mooringFile string) (*definition.Definition, bool, error) {
	if mooringFile == "" {
		mooringFile = "mooring.yaml"
	}
	if b, err := repo.CatFile(ctx, sha, mooringFile); err == nil {
		d, perr := definition.ParseNamed(b, mooringFile)
		if perr != nil {
			return nil, false, refusedFile(mooringFile, perr)
		}
		d.Metadata.Slug = slug
		return d, false, nil
	}
	// The CatFile failed (the file is absent, or it's a symlink/gitlink/wrong mode).
	// Scaffolding a generic default is the right "connect a repo that has no config
	// yet" behavior ONLY for the plain mooring.yaml. An app explicitly connected to a
	// NAMED variant (mooring.prod.yaml, …) exists BECAUSE of that file — if it's gone
	// at the deployed commit, fail closed rather than silently replacing the operator's
	// real config with a guessed single-service app under the same slug.
	if mooringFile != "mooring.yaml" {
		return nil, false, fmt.Errorf("the mooring file %q this app was connected to is missing (or not a regular file) at %s — restore it in the repo, or reconnect the app to a different file", mooringFile, shortSha(sha))
	}
	// No mooring.yaml — scaffold a single build service from the detected stack.
	files, err := repo.LsFiles(ctx, sha)
	if err != nil {
		return nil, false, fmt.Errorf("list repo files: %w", err)
	}
	// Only root-level mooring files are read. One in a subfolder means the operator meant it to
	// be the app's definition: fail instead of deploying a guessed app in its place.
	if nested := nestedMooringFile(files); nested != "" {
		return nil, false, fmt.Errorf("no %s at the repository root, but the repo has %s — Mooring reads only root-level mooring.yaml / mooring.<variant>.yaml files; move it to the repository root", mooringFile, nested)
	}
	b, derr := builder.Resolve(builder.Spec{Language: "auto"}, topLevelSet(files))
	if derr != nil {
		return nil, false, fmt.Errorf("no %s in the repo and %w — add a %s", mooringFile, derr, mooringFile)
	}
	d := &definition.Definition{
		APIVersion: definition.APIVersion,
		Kind:       "App",
		Metadata:   definition.Metadata{Slug: slug},
		Spec: definition.Spec{
			Compose: definition.Compose{
				Source:   definition.SourceGenerated,
				Services: map[string]definition.Service{"app": {Build: &definition.Build{Language: b.Name()}}},
			},
		},
	}
	return d, true, nil
}

// writeGeneratedDockerfiles renders the Mooring-owned Dockerfile for each build
// service and writes it under the run dir at builder.DockerfilePath (confined,
// symlink-safe). Detection (language: auto) reads the repo's top-level file list at
// the pinned commit.
// writeGeneratedDockerfiles generates + writes each build service's Dockerfile and returns the set
// of service names whose generated image runs as the pinned non-root UID (from the actual generated
// Dockerfile, so an auto-detected php build that runs as www-data is correctly excluded). The caller
// uses that set to reconcile only those services' data-volume ownership to the pinned UID.
func (s *Server) writeGeneratedDockerfiles(ctx context.Context, repo *git.Repo, sha, rd string, def *definition.Definition, onLine func(string)) (map[string]bool, error) {
	// CRITICAL: the build context is the run dir, which also holds .mooring/ (rendered config, secret
	// VALUES, certificate keys). Every ignore file a builder reads keeps it out, so `COPY . .` can never
	// bake one into an image layer.
	var ignore []byte
	if defHasBuild(def) {
		var err error
		if ignore, err = buildIgnore(ctx, repo, sha); err != nil {
			return nil, err
		}
		if err := writeRootDockerignore(rd, ignore, onLine); err != nil {
			return nil, err
		}
	}
	wrote := map[string]bool{} // names under .mooring/ this deploy wrote
	nonrootSvcs := map[string]bool{}
	var files []string
	names := make([]string, 0, len(def.Spec.Compose.Services))
	for n := range def.Spec.Compose.Services {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		svc := def.Spec.Compose.Services[name]
		if svc.Build == nil {
			continue
		}
		if files == nil {
			var err error
			if files, err = repo.LsFiles(ctx, sha); err != nil {
				return nil, fmt.Errorf("list repo files: %w", err)
			}
		}
		// Auto-detection (language: auto) reads the files in the service's build dir
		// (the repo root when build.dir is unset), so a Go service in a subdir of a
		// Node repo detects correctly.
		spec, detect := buildSpecFor(name, svc), filesInDir(files, svc.Build.Dir)
		dockerfile, err := builder.Generate(spec, detect)
		if err != nil {
			return nil, fmt.Errorf("service %q: %w", name, err)
		}
		if builder.RunsAsNonroot(dockerfile) {
			nonrootSvcs[name] = true
		}
		dest := filepath.Join(rd, filepath.FromSlash(builder.DockerfilePath(name)))
		if _, err := runDirRel(dest, rd); err != nil {
			return nil, fmt.Errorf("service %q: generated Dockerfile path escapes the run dir", name)
		}
		// atomicWrite refuses a link anywhere on the path.
		if err := atomicWrite(dest, []byte(dockerfile), 0o644, rd); err != nil {
			return nil, fmt.Errorf("service %q: write Dockerfile: %w", name, err)
		}
		// BuildKit reads <Dockerfile>.dockerignore next to the Dockerfile INSTEAD of the context root's
		// .dockerignore, so a stale or planted one would decide what the build context holds: each build
		// service gets its own, the same as the root file. (Service names hold no dot, so this name is never
		// another service's Dockerfile.)
		if err := atomicWrite(dest+".dockerignore", ignore, 0o644, rd); err != nil {
			return nil, fmt.Errorf("service %q: write the Dockerfile's .dockerignore: %w", name, err)
		}
		wrote[filepath.Base(dest)], wrote[filepath.Base(dest)+".dockerignore"] = true, true
		onLine("generated Dockerfile for " + name)
		if builder.ServesDirAsIs(spec, detect) {
			s.warnServedRepoFiles(ctx, repo, sha, def.Metadata.Slug, name, spec.Dir, ignore, onLine)
		}
	}
	if err := removeStaleDockerfiles(rd, wrote, onLine); err != nil {
		return nil, err
	}
	return nonrootSvcs, nil
}

// servedFilesWait bounds warnServedRepoFiles (its listing and reads of the commit's files). A var for tests.
var servedFilesWait = 10 * time.Second

// servedFilesChecked, when set (tests only), gives the context warnServedRepoFiles checks the files with once it
// has listed them.
var servedFilesChecked func(ctx context.Context) context.Context

// warnServedRepoFiles writes the deploy's warning about the committed files a static service with no build step
// serves as they are (builder.ExposedFiles: .env files, SQL dumps, private keys), judged with ignore, the
// .dockerignore its build reads. It lists the files under build.dir (dir) itself. An ignore file past the limits
// the check applies one within makes the warning name every such file (builder.UncheckedExposureWarning), and a
// check that did not cover every file (the time bound, the files git did not list, the key files not read) says it
// is incomplete (builder.IncompleteExposureWarning). It never fails the deploy: when the check can't tell (git
// failing, an ignore file Docker refuses too, the deploy itself ending) there is no warning.
func (s *Server) warnServedRepoFiles(ctx context.Context, repo *git.Repo, sha, slug, service, dir string, ignore []byte, onLine func(string)) {
	defer func() {
		// Intentional: a warning never fails the deploy, a panic in the check included.
		if rec := recover(); rec != nil {
			s.logDeployPanic("served files warning", slug, rec, "service", service)
		}
	}()
	deploy := ctx
	ctx, cancel := context.WithTimeout(ctx, servedFilesWait)
	defer cancel()
	folder := builder.ServedFolder(dir)
	files, cut, err := repo.LsFilesIn(ctx, sha, folder)
	if err == nil && len(files) == 0 && folder != "" {
		if repo.FileExists(ctx, sha, folder) {
			files = []string{folder} // build.dir names a file: COPY serves that file
		} else if ctx.Err() != nil {
			err = ctx.Err() // FileExists says false on any error: a lookup the bound cut off is not "no file"
		}
	}
	var e builder.Exposure
	if err == nil {
		if servedFilesChecked != nil {
			ctx = servedFilesChecked(ctx)
		}
		e, err = builder.ExposedFiles(ctx, dir, files, ignore, func(rel string) ([]byte, error) {
			return repo.CatFile(ctx, sha, rel)
		})
	}
	incomplete := e.Incomplete
	switch {
	case err != nil && errors.Is(err, context.DeadlineExceeded) && deploy.Err() == nil:
		// Intentional: the listing too. A check its own bound cut off says so, with what it found by then; only a
		// git failure (any other error) leaves the warning out.
		incomplete = append(incomplete, "it ran out of time")
	case err != nil:
		if s.log != nil {
			s.log.Debug("served files warning skipped", "project", slug, "service", service, "err", err)
		}
		return
	}
	if cut {
		// len(files), not LsFilesCap: git's 8 MiB output limit cuts a list of long names sooner.
		why := fmt.Sprintf("it looks at the first %d of the repository's files only", len(files))
		if folder != "" {
			why = fmt.Sprintf("it looks at the first %d of the files in %q only", len(files), folder)
		}
		incomplete = append([]string{why}, incomplete...)
	}
	var line string
	switch {
	case len(incomplete) > 0:
		line = builder.IncompleteExposureWarning(service, e.Paths, e.Unchecked, incomplete)
	case e.Unchecked != "":
		line = builder.UncheckedExposureWarning(service, e.Paths, e.Unchecked)
	default:
		line = builder.ExposureWarning(service, e.Paths)
	}
	if line != "" {
		onLine(line)
	}
}

// removeStaleDockerfiles removes every .mooring/Dockerfile.* not in keep (the Dockerfiles and ignore files
// this deploy wrote): those of a service that no longer builds or was removed, and anything else put
// there. A link or a non-regular file there is reported and left: safefs never follows or removes one.
func removeStaleDockerfiles(rd string, keep map[string]bool, onLine func(string)) error {
	names, err := safefs.ReadDirNames(rd, ".mooring")
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, n := range names {
		if !strings.HasPrefix(n, "Dockerfile.") || keep[n] {
			continue
		}
		if err := safefs.Remove(rd, ".mooring/"+n); err != nil && !errors.Is(err, fs.ErrNotExist) {
			onLine("warning: " + err.Error())
		}
	}
	return nil
}

// reconciledVol records a volume whose ownership reconcileVolumeOwnership changed, and the UID it
// previously had — so the deploy can roll it back if the subsequent `up` fails.
type reconciledVol struct {
	name    string
	prevUID int
}

// reconcileVolumeOwnership restores each eligible named, writable data volume to the pinned non-root
// UID before `up` — healing the UID-drift class (see internal/builder.NonrootUID). A volume is
// eligible ONLY when EVERY service that mounts it runs as the pinned UID (nonrootSvcs, derived from
// the real generated Dockerfile so an auto-detected php/root build is excluded): a volume shared with
// a service that runs as a different UID (a stock postgres at 999, php at www-data) is left
// untouched, so we never rewrite a co-consumer's ownership. Read-only-only volumes are skipped
// (nothing writes them). BEST-EFFORT — a reconcile failure is logged and never fails the deploy. It
// returns the volumes it actually changed (with their prior UID) so the caller can roll ownership
// back if the deploy then fails (otherwise a chowned volume + a failed `up` would leave the still-
// running OLD container unable to write its own data).
func (s *Server) reconcileVolumeOwnership(ctx context.Context, slug string, def *definition.Definition, nonrootSvcs map[string]bool, onLine func(string)) []reconciledVol {
	if s.runner == nil || len(nonrootSvcs) == 0 {
		return nil
	}
	var changed []reconciledVol
	for _, volShort := range eligibleReconcileVolumes(def, nonrootSvcs) {
		volName := slug + "_" + volShort // compose's default naming: <project>_<volume>
		prev, did, err := s.runner.ReconcileVolumeOwner(ctx, volName, builder.NonrootUID, onLine)
		if err != nil {
			s.log.Warn("volume ownership reconcile failed (continuing deploy)", "app", slug, "volume", volName, "err", err)
			continue
		}
		if did {
			changed = append(changed, reconciledVol{name: volName, prevUID: prev})
			onLine(fmt.Sprintf("• healed UID drift: reconciled volume %s to uid %d", volName, builder.NonrootUID))
			s.log.Info("reconciled volume ownership", "app", slug, "volume", volName, "from_uid", prev, "to_uid", builder.NonrootUID)
		}
	}
	return changed
}

// eligibleReconcileVolumes returns the short names of named volumes safe to reconcile to the pinned
// non-root UID: writable (something writes it), and mounted ONLY by services that run as that UID
// (all consumers ∈ nonrootSvcs). A volume shared with a service that runs as a different UID (a stock
// postgres at 999, php at www-data, a root build) is EXCLUDED, so the chown never rewrites a
// co-consumer's ownership. Pure + sorted for deterministic order and unit testing.
func eligibleReconcileVolumes(def *definition.Definition, nonrootSvcs map[string]bool) []string {
	type volUse struct {
		consumers map[string]bool
		writable  bool
	}
	uses := map[string]*volUse{}
	for name, svc := range def.Spec.Compose.Services {
		for _, v := range svc.Volumes {
			if v.Name == "" { // a run-dir bind, not a named volume
				continue
			}
			u := uses[v.Name]
			if u == nil {
				u = &volUse{consumers: map[string]bool{}}
				uses[v.Name] = u
			}
			u.consumers[name] = true
			if !v.ReadOnly {
				u.writable = true
			}
		}
	}
	var out []string
	for volShort, u := range uses {
		if !u.writable {
			continue // never written → no drift to heal
		}
		allPinned, anyPinned := true, false
		for c := range u.consumers {
			if nonrootSvcs[c] {
				anyPinned = true
			} else {
				allPinned = false
			}
		}
		if anyPinned && allPinned {
			out = append(out, volShort)
		}
	}
	sort.Strings(out)
	return out
}

// rollbackVolumeOwnership restores volumes reconcileVolumeOwnership changed back to their prior UID —
// called when the deploy's `up` fails, so a chowned volume plus a still-running OLD container never
// leaves that container unable to write its own data. Best-effort + detached (a cancelled deploy
// still rolls back).
// volumesOnlyFor returns the reconciled volumes whose every user (a service of def mounting it) is in svcs.
func volumesOnlyFor(def *definition.Definition, slug string, vols []reconciledVol, svcs []string) []reconciledVol {
	in := make(map[string]bool, len(svcs))
	for _, s := range svcs {
		in[s] = true
	}
	var out []reconciledVol
	for _, v := range vols {
		only, used := true, false
		for name, svc := range def.Spec.Compose.Services {
			for _, m := range svc.Volumes {
				if m.Name != "" && slug+"_"+m.Name == v.name {
					used = true
					only = only && in[name]
				}
			}
		}
		if used && only {
			out = append(out, v)
		}
	}
	return out
}

func (s *Server) rollbackVolumeOwnership(ctx context.Context, changed []reconciledVol, onLine func(string)) {
	if s.runner == nil {
		return
	}
	for _, v := range changed {
		if _, _, err := s.runner.ReconcileVolumeOwner(ctx, v.name, v.prevUID, onLine); err != nil {
			s.log.Warn("volume ownership rollback failed", "volume", v.name, "to_uid", v.prevUID, "err", err)
			continue
		}
		onLine(fmt.Sprintf("• deploy failed — rolled volume %s ownership back to uid %d", v.name, v.prevUID))
		s.log.Info("rolled back volume ownership after failed deploy", "volume", v.name, "to_uid", v.prevUID)
	}
}

// buildSpecFor projects a definition build onto the builder spec (non-root defaults on).
func buildSpecFor(name string, svc definition.Service) builder.Spec {
	b := svc.Build
	nonroot := true
	if b.Nonroot != nil {
		nonroot = *b.Nonroot
	}
	return builder.Spec{
		Service:  name,
		Language: b.Language,
		Dir:      b.Dir,
		Version:  b.Version,
		Base:     b.Base,
		Install:  b.Install,
		Build:    b.BuildCmd,
		Start:    b.Start,
		Env:      b.Env,
		Packages: b.Packages,
		Output:   b.Output,
		Nonroot:  nonroot,
	}
}

// ensureGeneratedSecrets mints any `spec.secrets[].generate` value that does not
// yet exist in the app's encrypted store, then persists the additions as a new
// version. It is the declarative replacement for a bootstrap script's `openssl
// rand`/`genrsa` lines: minted server-side, stored encrypted, never displayed.
//
// It is strictly idempotent — a name that already has a value is left untouched,
// so re-deploys never rotate a live secret out from under a running app. A keypair
// generate (rsa/ed25519) mints two entries: the private key under <NAME> and the
// derived public key under <NAME>_PUB, both base64-encoded (Enc="b64") so the
// PEM survives the no-newline store and is decoded when written as a secret_file.
//
// After minting it runs checkEnvSecrets, so a `generate:` secret referenced from env never
// reads as missing: the deploy calls this once, before the env is read.
func (s *Server) ensureGeneratedSecrets(ctx context.Context, project string, def *definition.Definition, onLine func(string)) error {
	if err := s.mintGeneratedSecrets(ctx, project, def, onLine); err != nil {
		return err
	}
	// Intentional: the env-secret check rides on this call because it is the deploy's one step that
	// runs right after minting and before the env is read or the run dir is touched.
	return s.checkEnvSecrets(ctx, project, def, onLine)
}

// checkEnvSecrets fails the deploy when a service env `{secret: NAME}` (not optional) has no
// entry in the app's env store — compose would otherwise start the container with the variable
// empty. A value explicitly set to "" counts as set. A PR preview never inherits the base app's
// pasted secrets, so there each missing one is a warning on the deploy log and the deploy goes on.
// Messages name the service, key and secret, never a value. The caller holds the gitDeploy gate: the
// app's repository settings are read as heldRepo reads them, and a read that fails fails the deploy.
func (s *Server) checkEnvSecrets(ctx context.Context, project string, def *definition.Definition, onLine func(string)) error {
	type ref struct{ svc, key, secret string }
	var refs []ref
	for _, name := range sortedServiceNames(def) {
		env := def.Spec.Compose.Services[name].Env
		keys := make([]string, 0, len(env))
		for k := range env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if ev := env[k]; ev.Secret != "" && !ev.Optional {
				refs = append(refs, ref{name, k, ev.Secret})
			}
		}
	}
	if len(refs) == 0 {
		return nil
	}
	// Intentional: only the env store counts. A value in the repo's committed .env would still
	// satisfy ${NAME} in compose, but a secret must be provisioned out-of-band, not committed.
	have := map[string]bool{}
	if s.envStore != nil {
		entries, _, err := s.envStore.Current(project)
		if err != nil {
			return fmt.Errorf("read env store: %w", err)
		}
		for _, e := range entries {
			have[e.Key] = true
		}
	}
	preview := false
	if s.gitStore != nil {
		cfg, ok, err := s.heldRepo(ctx, project)
		if err != nil {
			return fmt.Errorf("could not read the repository settings: %w", err)
		}
		preview = ok && cfg.PreviewOf != ""
	}
	var missing []string
	for _, r := range refs {
		if have[r.secret] {
			continue
		}
		if preview {
			// Intentional: a preview deploys without the base app's pasted secrets by design
			// (preview.go), so failing here would make every such preview undeployable.
			onLine(fmt.Sprintf("warning: service %q env %s: secret %q has no value in this preview — the variable is empty", r.svc, r.key, r.secret))
			continue
		}
		missing = append(missing, fmt.Sprintf("service %q env %s: secret %q has no value", r.svc, r.key, r.secret))
	}
	if len(missing) == 0 {
		return nil
	}
	return fmt.Errorf("%s — set it before deploying, or mark it optional: true", strings.Join(missing, "; "))
}

// mintGeneratedSecrets is the minting half of ensureGeneratedSecrets.
func (s *Server) mintGeneratedSecrets(ctx context.Context, project string, def *definition.Definition, onLine func(string)) error {
	type want struct{ name, spec string }
	var wants []want
	for _, sec := range def.Spec.Secrets {
		if sec.Generate != "" {
			wants = append(wants, want{sec.Name, sec.Generate})
		}
	}
	if len(wants) == 0 {
		return nil
	}
	if s.envStore == nil {
		return fmt.Errorf("secret store unavailable")
	}
	cur, _, err := s.envStore.Current(project)
	if err != nil {
		return err
	}
	existing := make(map[string]bool, len(cur))
	for _, e := range cur {
		existing[e.Key] = true
	}
	// A keypair's two halves (NAME, NAME_PUB) must come from one pair: one is minted only while neither name has
	// a value, and saved only while neither still has one (halfSet).
	halfSet := func(w want) bool {
		return secretgen.IsKeypair(w.spec) && existing[w.name+secretgen.PubSuffix]
	}
	// What the new values will take in the store, worked out before minting any: minting costs CPU
	// (an rsa:4096 key about 0.6 s) while the deploy gate is held, and the store refuses to grow past its
	// limit anyway.
	size, err := s.envStore.Size(project)
	if err != nil {
		return err
	}
	grow := envstore.GrowthFrom(size, len(cur))
	newNames := 0
	planned := map[string]bool{}
	for _, w := range wants {
		if existing[w.name] || planned[w.name] || halfSet(w) {
			continue
		}
		planned[w.name] = true
		lens, err := secretgen.MaxValueLens(w.spec)
		if err != nil {
			return fmt.Errorf("secret %q: %w", w.name, err)
		}
		suffixes := []string{""}
		enc := ""
		if len(lens) == 2 {
			suffixes, enc = []string{"", secretgen.PubSuffix}, "b64"
		}
		for i, suf := range suffixes {
			if !existing[w.name+suf] {
				grow.Add(w.name+suf, lens[i], enc, true)
			}
		}
		newNames++
	}
	if newNames > 0 && grow.Size() > envstore.MaxBytes {
		return &textErr{msg: fmt.Sprintf("minting %d new generate: secrets could bring the app's environment to %s in Mooring's store, more than the %d MiB it keeps per app (env values and secrets together); remove secrets the app no longer uses on its Env page: a generate: secret that was renamed or removed from mooring.yaml stays in the store until it is removed there", newNames, envstore.MiB(grow.Size()), envstore.MaxBytes>>20), err: envstore.ErrTooLarge}
	}
	var added []envstore.Entry
	var pairs []string // the keypairs minted, by NAME
	for _, w := range wants {
		if existing[w.name] {
			continue // never overwrite a live value
		}
		if halfSet(w) {
			onLine(keypairHalfLine(w.name, w.name+secretgen.PubSuffix, false))
			continue
		}
		// The deploy's deadline or a cancel stops minting between keys; nothing minted so far is saved.
		if err := ctx.Err(); err != nil {
			why := "the deploy was cancelled"
			if errors.Is(err, context.DeadlineExceeded) {
				why = "the deploy ran out of time"
			}
			return &textErr{msg: fmt.Sprintf("minting stopped before secret %q: %s; nothing this deploy minted was saved", w.name, why), err: err}
		}
		outs, err := secretgen.Mint(w.spec)
		if err != nil {
			return fmt.Errorf("secret %q: %w", w.name, err)
		}
		for _, o := range outs {
			key := w.name + o.NameSuffix
			if existing[key] {
				continue
			}
			added = append(added, envstore.Entry{Key: key, Value: secret.New(o.Value), Secret: true, Enc: o.Enc})
			existing[key] = true
		}
		if len(outs) == 2 {
			pairs = append(pairs, w.name)
		}
		onLine("minted secret " + w.name)
	}
	if len(added) == 0 {
		return nil
	}
	// The store is read again as the minted values are saved, in one transaction: a change saved while
	// minting ran (seconds for rsa keys; the Env page, a setup capture) is kept, and a name it gave a value
	// keeps that value. A minted keypair is saved only while both its names still have no value: with one half
	// set meanwhile, saving the other would leave two halves of different pairs.
	var dropped []string // a line for each minted keypair not saved; set by the change, which runs once
	if _, err := s.envStore.Update(ctx, project, "generate", func(now []envstore.Entry) ([]envstore.Entry, bool) {
		dropped = nil
		have := make(map[string]bool, len(now))
		for _, e := range now {
			have[e.Key] = true
		}
		skip := map[string]bool{}
		for _, name := range pairs {
			pub := name + secretgen.PubSuffix
			for _, half := range []string{name, pub} {
				if have[half] {
					skip[name], skip[pub] = true, true
					dropped = append(dropped, keypairHalfLine(name, half, true))
					break
				}
			}
		}
		next := append([]envstore.Entry(nil), now...)
		for _, e := range added {
			if !have[e.Key] && !skip[e.Key] {
				next = append(next, e)
			}
		}
		return next, len(next) > len(now)
	}); err != nil {
		return fmt.Errorf("persist generated secrets: %w", err)
	}
	for _, l := range dropped {
		onLine(l)
	}
	return nil
}

// keypairHalfLine is the deploy-log line for a generate: keypair NAME that got no new pair because half (NAME or
// NAME_PUB) has a value: already when the deploy read the store (not minted), or set while the pair was minted
// (meanwhile: not saved). Its other half is left as it is.
func keypairHalfLine(name, half string, meanwhile bool) string {
	what := "keypair " + name + " not minted: " + half + " has a value"
	if meanwhile {
		what = "minted keypair " + name + " not saved: " + half + " was given a value while it was minted"
	}
	return what + "; " + name + " and " + name + secretgen.PubSuffix + " must come from one pair: set both on the Environment page, or remove " + half + " and deploy again"
}

// textErr is an error with its own text that still matches err (errors.Is / errors.As).
type textErr struct {
	msg string
	err error
}

func (e *textErr) Error() string { return e.msg }
func (e *textErr) Unwrap() error { return e.err }

// materializeManaged renders each service's config_files (from the repo @ pinned
// commit, or an inline template) and writes each secret_files value (from the
// encrypted store) into the run dir at the Mooring-managed paths — the read-only
// bind mounts for these were already emitted into the generated compose by reconcile.
// All writes go through atomicWrite (no link followed); every file is 0644 so the container can read it.
// (cert_bindings sync is a follow-on — it integrates with the edge cert issuance.)
func (s *Server) materializeManaged(ctx context.Context, repo *git.Repo, sha, rd, project string, def *definition.Definition) error {
	snap := s.newEnvSnapshot(project) // the store read once for every file below
	// The deploy's masks (its log, Mooring's log) take in what the files below are filled in from, before any
	// later line can show it: the store may have changed since the deploy read its env.
	snap.onRead = func(cur []envstore.Entry) { s.publishDeployMasks(project, cur) }
	names := make([]string, 0, len(def.Spec.Compose.Services))
	for n := range def.Spec.Compose.Services {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		svc := def.Spec.Compose.Services[name]
		for i, cf := range svc.ConfigFiles {
			var content []byte
			if cf.Repo != "" {
				b, err := repo.CatFile(ctx, sha, cf.Repo) // pinned commit; rejects symlinks/gitlinks
				if err != nil {
					return fmt.Errorf("service %q config file %q: %w", name, cf.Repo, err)
				}
				content = b
			} else {
				content = []byte(cf.Template)
			}
			// Render {{hm.KEY}} tokens against the file's explicit bindings (literal /
			// secret / env / app / cert); the app's own ${…} survive untouched.
			rendered, _, rerr := cfgfile.Render(content, s.configFileResolver(snap, project, name, svc, cf.Bindings))
			if rerr != nil {
				return fmt.Errorf("service %q config file: %w", name, rerr)
			}
			dest := filepath.Join(rd, filepath.FromSlash(definition.ManagedConfigPath(name, i)))
			if _, err := runDirRel(dest, rd); err != nil {
				return fmt.Errorf("service %q config file path escapes the run dir", name)
			}
			// 0644 (world-readable): the bind-mounted file must be readable by the
			// CONTAINER's process, which runs as a non-root user different from the
			// mooring user that wrote it — a 0600/0640 mooring-owned file EACCESes
			// inside the container. Host exposure is confined by the 0700 run dir (only
			// mooring + root can traverse it), so this does not widen on-host access.
			if err := atomicWrite(dest, rendered, 0o644, rd); err != nil {
				return fmt.Errorf("service %q config file: %w", name, err)
			}
		}
		for _, sec := range svc.SecretFiles {
			if s.envStore == nil {
				return fmt.Errorf("service %q secret_files %q: secret store unavailable", name, sec)
			}
			ent, ok, err := snap.get(sec)
			if err != nil {
				return fmt.Errorf("service %q secret_files %q: %w", name, sec, err)
			}
			if !ok {
				return fmt.Errorf("service %q secret_files %q: secret has no value — set it before deploying", name, sec)
			}
			// Decode any storage encoding (a generated PEM keypair is stored
			// base64'd) so the file holds the real PEM/value bytes.
			val, err := ent.DecodedValue()
			if err != nil {
				return fmt.Errorf("service %q secret_files %q: decode: %w", name, sec, err)
			}
			dest := filepath.Join(rd, filepath.FromSlash(definition.ManagedSecretPath(name, sec)))
			if _, err := runDirRel(dest, rd); err != nil {
				return fmt.Errorf("service %q secret file path escapes the run dir", name)
			}
			// 0644 like config files above: the container (non-root, different UID)
			// must be able to read this bind-mounted secret file; on-host access stays
			// confined by the 0700 run dir. (A 0600 file is unreadable in the container.)
			if err := atomicWrite(dest, val, 0o644, rd); err != nil {
				return fmt.Errorf("service %q secret file: %w", name, err)
			}
		}
	}
	return nil
}

// mooringIgnoreLines end every .dockerignore Mooring builds with. Docker applies the LAST pattern that
// matches a path, so nothing the repository wrote above them can bring back anything under .mooring
// (rendered config, secret values, certificate keys, the generated Dockerfiles).
// Intentional: both patterns. BuildKit and the classic builder judge a path partly from its parent
// directory's results, and with `.mooring` + `!.mooring/secrets` above, a trailing `.mooring` alone lets
// .mooring/secrets/* through (reproduced with real builds); `.mooring/**` matches every path under the
// directory by itself.
const mooringIgnoreLines = "# Mooring: its own files never go into the build context\n.mooring\n.mooring/**\n"

// buildIgnore is the .dockerignore Mooring builds with: the repository's own root .dockerignore at the
// commit sha, read from git (repoDockerignore), never from the run dir, then mooringIgnoreLines. The run
// dir's root .dockerignore is only ever this: the checkout and the deleted-file prune leave that name
// alone (mooringOwnedPath), so a checkout that fails halfway can't leave the repository's own file there
// for a later build to read.
func buildIgnore(ctx context.Context, repo *git.Repo, sha string) ([]byte, error) {
	b, err := repoDockerignore(ctx, repo, sha)
	if err != nil {
		return nil, err
	}
	return withMooringIgnoreLines(b), nil
}

// withMooringIgnoreLines is the repository's patterns b, then mooringIgnoreLines on lines of their own.
func withMooringIgnoreLines(b []byte) []byte {
	var buf bytes.Buffer
	buf.Write(b)
	if len(b) > 0 && b[len(b)-1] != '\n' {
		buf.WriteByte('\n')
	}
	buf.WriteString(mooringIgnoreLines)
	return buf.Bytes()
}

// repoDockerignore is the repository's root .dockerignore at sha, or nil when the commit has none. It is
// read from git with cat-file's 1 MiB cap; one that is a link, not a file, or larger is an error: building
// without the repository's patterns would put into the image what the repository keeps out of it.
func repoDockerignore(ctx context.Context, repo *git.Repo, sha string) ([]byte, error) {
	if repo == nil {
		return nil, errors.New("read the repository's .dockerignore: the app's git store is not available")
	}
	root, err := repo.LsTreeRoot(ctx, sha)
	if err != nil {
		return nil, fmt.Errorf("read the repository's .dockerignore: %w", err)
	}
	if !slices.Contains(root, ".dockerignore") {
		return nil, nil
	}
	b, err := repo.CatFile(ctx, sha, ".dockerignore")
	if err != nil {
		return nil, fmt.Errorf("read the repository's .dockerignore (Mooring reads a regular file of at most 1 MiB): %w", err)
	}
	return b, nil
}

// writeRootDockerignore writes ignore as the run dir's root .dockerignore. BuildKit prefers each
// Dockerfile's own ignore file (writeGeneratedDockerfiles); the root one is for a builder that reads only
// the context root's (the classic builder, which docker compose falls back to when the buildx plugin is
// missing).
//
// Mooring owns that name: a directory there (a deploy of a commit with a .dockerignore directory, before the
// checkout left the name alone, put one in the run dir, and the deleted-file prune empties it but never
// removes it) is removed first, with a line to onLine (nil: none); otherwise every deploy of a build app
// would fail on it. A link there is refused and kept, as for any file Mooring writes in the run dir.
func writeRootDockerignore(rd string, ignore []byte, onLine func(string)) error {
	if fi, err := safefs.Lstat(rd, ".dockerignore"); err == nil && fi.IsDir() {
		// Intentional: os.RemoveAll, not safefs, which removes only regular files. Go's RemoveAll on Linux and
		// macOS removes a tree with unlinkat and openat(O_NOFOLLOW|O_DIRECTORY) relative to the directory it
		// opened, so it never follows a link inside the tree, and one swapped in for the directory after the
		// check is unlinked itself; rd is Mooring's own path. Lstat saw a directory, not a link to one.
		if err := os.RemoveAll(filepath.Join(rd, ".dockerignore")); err != nil {
			return fmt.Errorf("remove the .dockerignore directory an earlier deploy left in the app directory (Mooring writes its own .dockerignore file there): %w", err)
		}
		if onLine != nil {
			onLine(staleDockerignoreRemoved)
		}
	}
	return atomicWrite(filepath.Join(rd, ".dockerignore"), ignore, 0o644, rd)
}

// staleDockerignoreRemoved is writeRootDockerignore's line when it removed a .dockerignore directory.
const staleDockerignoreRemoved = "removed the .dockerignore directory an earlier deploy left in the app directory; Mooring writes its own .dockerignore file there"

// refreshBuildIgnores rewrites, from slug's deployed commit sha, every ignore file a build in its run dir
// can read: the root .dockerignore and the one next to each generated Dockerfile (.mooring/Dockerfile.<svc>).
// Each deploy writes them; this is for a run dir that a deploy of an earlier version left. That still holds
// the repository's own root .dockerignore (with `.mooring` added only when no line already named it, so a
// repository's `!.mooring/secrets` re-included Mooring's secret files) and no file next to a Dockerfile,
// and a build outside a deploy — a redeploy, a scheduled task or a start that builds a missing image —
// reads those until the app is deployed again. A run dir with no generated Dockerfile is left alone:
// nothing there is built.
func (s *Server) refreshBuildIgnores(ctx context.Context, slug, sha string) error {
	rd := filepath.Clean(s.appRunDir(slug))
	names, err := safefs.ReadDirNames(rd, ".mooring")
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var dockerfiles []string
	for _, n := range names {
		// Service names hold no dot: Dockerfile.<svc>, never Dockerfile.<svc>.dockerignore.
		if svc, ok := strings.CutPrefix(n, "Dockerfile."); ok && svc != "" && !strings.Contains(svc, ".") {
			dockerfiles = append(dockerfiles, n)
		}
	}
	if len(dockerfiles) == 0 {
		return nil
	}
	ignore, err := buildIgnore(ctx, s.existingRepo(slug), sha)
	if err != nil {
		return err
	}
	if err := writeRootDockerignore(rd, ignore, func(l string) {
		if s.log != nil {
			s.log.Info("build ignore files: "+l, "app", slug)
		}
	}); err != nil {
		return err
	}
	for _, n := range dockerfiles {
		if err := atomicWrite(filepath.Join(rd, ".mooring", n+".dockerignore"), ignore, 0o644, rd); err != nil {
			return err
		}
	}
	return nil
}

// managedDigests hashes each service's materialized managed files (config_files,
// secret_files, cert tls.crt/key) so a content change can be detected across deploys
// (compose only diffs a service's config, not its bind-mounted file CONTENT). A
// service with no managed files has no entry.
func (s *Server) managedDigests(rd string, def *definition.Definition) map[string]string {
	return s.managedDigestsOf(rd, def, nil)
}

// managedDigestsOf is managedDigests counting only the cert bindings certCounts keeps (all when nil).
func (s *Server) managedDigestsOf(rd string, def *definition.Definition, certCounts func(service, host string) bool) map[string]string {
	out := map[string]string{}
	for _, name := range sortedServiceNames(def) {
		svc := def.Spec.Compose.Services[name]
		h := sha256.New()
		any := false
		add := func(rel string) {
			b, err := safefs.ReadFileLimit(rd, rel, maxManagedFile)
			if err != nil {
				return
			}
			fmt.Fprintf(h, "%s\x00%d\x00", rel, len(b))
			h.Write(b)
			any = true
		}
		for i := range svc.ConfigFiles {
			add(definition.ManagedConfigPath(name, i))
		}
		for _, sec := range svc.SecretFiles {
			add(definition.ManagedSecretPath(name, sec))
		}
		for _, cb := range svc.CertBindings {
			if certCounts != nil && !certCounts(name, cb.Hostname) {
				continue
			}
			add(definition.ManagedCertDir(name, cb.Hostname) + "/tls.crt")
			add(definition.ManagedCertDir(name, cb.Hostname) + "/tls.key")
		}
		if any {
			out[name] = hex.EncodeToString(h.Sum(nil))
		}
	}
	return out
}

// readDigestState reads the last deploy's per-service managed-file digests.
func readDigestState(rd string) map[string]string {
	out := map[string]string{}
	b, err := safefs.ReadFileLimit(rd, ".mooring/state/digests", runDirReadCap) // one short line per service
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(line, " "); ok && k != "" {
			out[k] = v
		}
	}
	return out
}

// writeDigestState records the current per-service managed-file digests (0600, under
// the gitignored .mooring tree so it never enters the build context).
func (s *Server) writeDigestState(rd string, m map[string]string) error {
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	var buf bytes.Buffer
	for _, k := range names {
		fmt.Fprintf(&buf, "%s %s\n", k, m[k])
	}
	return atomicWrite(filepath.Join(rd, ".mooring", "state", "digests"), buf.Bytes(), 0o600, rd)
}

// changedServices are the services whose managed-file digest changed since last
// deploy. New services (no prior digest) are excluded — the `up` creates them.
func changedServices(old, current map[string]string) []string {
	var out []string
	for svc, h := range current {
		if prev, ok := old[svc]; ok && prev != h {
			out = append(out, svc)
		}
	}
	sort.Strings(out)
	return out
}

// defaultCaddyCertRoot is where the managed edge (Caddy, XDG_DATA_HOME=/var/lib/caddy)
// stores its issued certs: <root>/<issuer-dir>/<hostname>/<hostname>.{crt,key}.
const defaultCaddyCertRoot = "/var/lib/caddy/caddy/certificates"

// certBindingRefusal is certBindingConflict's refusal, told apart from a check that could not be made.
type certBindingRefusal struct{ msg string }

func (e *certBindingRefusal) Error() string { return e.msg }

func isCertBindingRefusal(err error) bool {
	var r *certBindingRefusal
	return errors.As(err, &r)
}

// certBindingConflict refuses a cert binding of project on hostname: the dashboard hostname (as
// dashboardHostnameConflict decides), a hostname another app routes (on any path) or binds, or one
// another app's catch-all route serves (one label below its apex) and this app doesn't route itself. The
// copied key would let that app serve, or read the traffic of, a name it doesn't own. Hostnames are
// compared as cfgstore.NormalHostname (any case, one trailing dot ignored). A refusal is a
// *certBindingRefusal; a lookup that failed is a plain error (the caller fails closed either way).
// Whether this app routes the hostname itself is judged on its stored routes (the dashboard form,
// renewal); a deploy judges it on the routes it deploys (certBindingConflictOwn).
func (s *Server) certBindingConflict(ctx context.Context, project, hostname string) error {
	return s.certBindingConflictOwn(ctx, project, hostname, nil)
}

// certBindingConflictOwn is certBindingConflict with own, when not nil, as the hostnames this app routes
// itself (cfgstore.NormalHostname, defRouteHosts) in place of its stored routes: a deploy stores its routes
// only after the rollout, but checks, registers and copies its cert bindings before.
func (s *Server) certBindingConflictOwn(ctx context.Context, project, hostname string, own map[string]bool) error {
	if s.dashboardHostnameConflict(hostname) != nil {
		return &certBindingRefusal{fmt.Sprintf("cert_binding %q is the dashboard hostname — pick a different one", hostname)}
	}
	usedBy := func(other string) error {
		return &certBindingRefusal{fmt.Sprintf("cert_binding %q is used by app %q — a cert binding can only name this app's own hostnames or one no other app uses", hostname, other)}
	}
	host := cfgstore.NormalHostname(hostname)
	// A catch-all route *.<apex> serves every name exactly one label below its apex.
	catchAll := ""
	if label, apex, ok := strings.Cut(host, "."); ok && label != "" && apex != "" {
		catchAll = "*." + apex
	}
	if s.edgeRoutes != nil {
		routes, err := s.edgeRoutes.List()
		if err != nil {
			return fmt.Errorf("cert_binding %q: could not check the edge routes: %w", hostname, err)
		}
		owner, catchAllOwner, routesIt := "", "", false
		for _, rt := range routes {
			rh := cfgstore.NormalHostname(rt.Hostname)
			if rt.AppID == project {
				routesIt = routesIt || rh == host
				continue
			}
			switch {
			case rh == host && (owner == "" || rt.AppID < owner):
				owner = rt.AppID
			case catchAll != "" && rh == catchAll && (catchAllOwner == "" || rt.AppID < catchAllOwner):
				catchAllOwner = rt.AppID
			}
		}
		if owner != "" {
			return usedBy(owner)
		}
		if own != nil {
			routesIt = own[host]
		}
		// A hostname this app routes itself (on any path) is its own, also under another app's catch-all.
		if catchAllOwner != "" && !routesIt {
			return &certBindingRefusal{fmt.Sprintf("cert_binding %q is served by app %q's catch-all route %q — a cert binding can only name this app's own hostnames or one no other app uses", hostname, catchAllOwner, catchAll)}
		}
	}
	if s.cfgStore != nil {
		owner, taken, err := s.cfgStore.CertBindingOwner(ctx, host, project)
		if err != nil {
			return fmt.Errorf("cert_binding %q: could not check the other apps' cert bindings: %w", hostname, err)
		}
		if taken {
			return usedBy(owner)
		}
	}
	return nil
}

// defCertBindingConflict is a deploy's certBindingConflict for each of def's cert bindings, which carry full
// hostnames once expandSubdomains has run: the app's own routes are def's (certBindingConflictOwn).
func (s *Server) defCertBindingConflict(ctx context.Context, project string, def *definition.Definition) error {
	own := defRouteHosts(def)
	for _, name := range sortedServiceNames(def) {
		for _, cb := range def.Spec.Compose.Services[name].CertBindings {
			if err := s.certBindingConflictOwn(ctx, project, cb.Hostname, own); err != nil {
				return err
			}
		}
	}
	return nil
}

// defRouteHosts is the set of def's edge-route hostnames (cfgstore.NormalHostname, any path), never nil:
// the routes its deploy stores (applyRoutes).
func defRouteHosts(def *definition.Definition) map[string]bool {
	out := map[string]bool{}
	for _, r := range def.Spec.Edge.Routes {
		out[cfgstore.NormalHostname(r.Hostname)] = true
	}
	return out
}

// registerCertBindings persists this app's cert_bindings into the cert store so the
// managed edge issues a cert for each hostname (a cert-only ACME subject), removes the
// ones mooring.yaml no longer names, with the certificate and key copied for them, then
// reconciles the edge. Best-effort: a reconcile failure (edge not owned / Caddy down) is
// logged, not fatal — issuance applies when the edge is up.
//
// A binding's record that can't be written fails it (certBindingRecordFailed) before anything is pruned:
// the records it wrote before are put back as they were (one it added goes, one it rewrote gets its old
// values), so the app's records are as they were before the call. So does a failure to record, once every
// record is written, that the one-time registration of the records older releases left out is done with this
// app (endCertBindingRecordsPass; certBindingRegistrationNotRecorded).
func (s *Server) registerCertBindings(ctx context.Context, project string, def *definition.Definition, onLine func(string)) error {
	if s.cfgStore == nil {
		return nil
	}
	// Fail closed on an undefined CA BEFORE writing anything — a cert binding can only
	// reference a CA the operator defined in config.yaml (no trust-injection).
	for _, name := range sortedServiceNames(def) {
		for _, cb := range def.Spec.Compose.Services[name].CertBindings {
			if cb.CA != "" && !s.cfg.HasEdgeCA(cb.CA) {
				return fmt.Errorf("cert_binding %q references unknown CA %q — define it in config.yaml edge.cas", cb.Hostname, cb.CA)
			}
		}
	}
	// Nor may it name the dashboard's hostname or another app's (also before anything is written).
	if err := s.defCertBindingConflict(ctx, project, def); err != nil {
		return err
	}
	// The records as they are before any is written, by binding name: what a failed write puts back.
	prev := map[string]cfgstore.CertBinding{}
	if defHasCertBindings(def) {
		rows, err := s.cfgStore.CertBindings(project)
		if err != nil {
			return certBindingsUnreadable(err)
		}
		for _, cb := range rows {
			prev[cb.BindingName] = cb
		}
	}
	any := false
	named := map[string]bool{}
	current := map[string]bool{} // service + " " + hostname of each binding mooring.yaml names
	var written []cfgstore.CertBinding
	for _, name := range sortedServiceNames(def) {
		for _, cb := range def.Spec.Compose.Services[name].CertBindings {
			named[certBindingKey(name, cb.Hostname)] = true
			current[name+" "+cfgstore.NormalHostname(cb.Hostname)] = true
			if err := s.saveDefinitionCertBinding(ctx, project, name, cb); err != nil {
				s.putBackCertBindingRecords(ctx, project, written, prev, onLine)
				return certBindingRecordFailed(name, cb.Hostname, err)
			}
			written = append(written, definitionCertBindingRecord(name, cb))
			any = true
		}
	}
	// Before the prune, also when def names no binding (the prune then removes every one the stored mooring.yaml
	// names): the one-time registration must never register again a binding this deploy removes.
	if err := s.endCertBindingRecordsPass(ctx, project); err != nil {
		s.putBackCertBindingRecords(ctx, project, written, prev, onLine)
		return certBindingRegistrationNotRecorded(err)
	}
	// A binding dropped from mooring.yaml goes too, before the reconcile: the edge stops issuing its
	// certificate and another app may bind the hostname. So does a row an older release wrote, under its
	// old name, for a binding still there (the row saved above replaces it). Rows the legacy form saved stay.
	pruned, err := s.cfgStore.PruneCertBindings(ctx, project, func(cb cfgstore.CertBinding) bool {
		return !named[cb.BindingName] && definitionCertBinding(cb)
	})
	if err != nil {
		onLine("warning: could not remove the cert bindings no longer in mooring.yaml: " + err.Error())
	}
	rd := filepath.Clean(s.appRunDir(project))
	for _, cb := range pruned {
		if service, ok := certBindingService(cb); ok && current[service+" "+cfgstore.NormalHostname(cb.Hostname)] {
			continue // renamed, not removed: its copy is the binding's
		}
		onLine("removed the cert binding for " + cb.Hostname + " (no longer in mooring.yaml)")
		// The key copy goes with the row, now: the running containers still mount it, and a later step of this
		// deploy may fail before any of them is replaced. The row's sync dir is its binding's managed cert dir
		// (definitionCertBinding).
		if rerr := removeCertCopy(rd, cb.SyncDirRel); rerr != nil {
			// Intentional: not fatal. Failing the deploy would keep the old containers, which mount the copy;
			// the new ones don't.
			s.log.Warn("deploy: could not remove the key copy of a cert binding no longer in mooring.yaml", "project", project, "hostname", cb.Hostname, "err", rerr)
			onLine("warning: the cert binding for " + cb.Hostname + " was removed, but " + rerr.Error())
		}
	}
	if (any || len(pruned) > 0) && s.edgeRecon != nil {
		if err := s.edgeRecon.Reconcile(ctx); err != nil {
			onLine("note: edge not reconciled yet (it issues the cert when up): " + err.Error())
		}
	}
	return nil
}

// saveDefinitionCertBinding writes the cert-store row for service's mooring.yaml cert binding cb: the edge
// issues a certificate for each row's hostname, and every other app's new route and cert binding is checked
// against the rows. cb.Hostname is already the final FQDN (any `subdomain:` was expanded upstream).
func (s *Server) saveDefinitionCertBinding(ctx context.Context, project, service string, cb definition.CertBinding) error {
	return s.cfgStore.SaveCertBinding(ctx, project, definitionCertBindingRecord(service, cb))
}

// definitionCertBindingRecord is the record saveDefinitionCertBinding writes for service's cert binding cb.
func definitionCertBindingRecord(service string, cb definition.CertBinding) cfgstore.CertBinding {
	return cfgstore.CertBinding{
		BindingName: certBindingKey(service, cb.Hostname),
		Hostname:    cb.Hostname,
		SyncDirRel:  definition.ManagedCertDir(service, cb.Hostname),
		Required:    true,
		CA:          cb.CA,
	}
}

// certBindingRecordFailed is a deploy's error for service's cert binding on host whose record could not be
// written (registerCertBindings).
func certBindingRecordFailed(service, host string, err error) error {
	return fmt.Errorf("cert_binding %q (service %q) could not be registered: %w — the deploy stopped before building anything; deploy again once Mooring's database accepts writes", host, service, err)
}

// certBindingRegistrationNotRecorded is a deploy's error when it could not record that it registered the app's
// cert bindings (endCertBindingRecordsPass, in registerCertBindings).
func certBindingRegistrationNotRecorded(err error) error {
	if malformed := (*appListMalformed)(nil); errors.As(err, &malformed) {
		// The database accepts writes: retrying changes nothing until the row is removed.
		return fmt.Errorf("could not record that this deploy registered the app's cert bindings: %w — the deploy stopped before building anything", err)
	}
	return fmt.Errorf("could not record that this deploy registered the app's cert bindings: %w — the deploy stopped before building anything; deploy again once Mooring's database accepts writes", err)
}

// certBindingsUnreadable is a deploy's error when the app's cert-binding records could not be read before
// it writes its own.
func certBindingsUnreadable(err error) error {
	return fmt.Errorf("could not read the app's cert binding records: %w — the deploy stopped before building anything; deploy again once Mooring's database can be read", err)
}

// putBackCertBindingRecords puts project's records written (registerCertBindings, before a write failed)
// back as prev, the records before the call by binding name, has them: one prev lacks goes, one whose values
// the call changed gets prev's again. It runs on a bounded context of its own (the write may have failed
// because ctx ended). What it could not put back is logged and said in the deploy log (onLine).
func (s *Server) putBackCertBindingRecords(ctx context.Context, project string, written []cfgstore.CertBinding, prev map[string]cfgstore.CertBinding, onLine func(string)) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), failedDeployCertCleanupTimeout)
	defer cancel()
	done := map[string]bool{}
	var failed []string
	putBack := false
	for _, w := range written {
		if done[w.BindingName] {
			continue
		}
		done[w.BindingName] = true
		p, had := prev[w.BindingName]
		var err error
		switch {
		case !had:
			err = s.cfgStore.DeleteCertBinding(ctx, project, w.BindingName)
		case sameCertBindingRecord(p, w):
			continue
		default:
			err = s.cfgStore.SaveCertBinding(ctx, project, p)
		}
		putBack = true
		if err != nil {
			failed = append(failed, w.Hostname+": "+err.Error())
		}
	}
	if len(failed) > 0 {
		s.log.Warn("deploy: could not put back the cert binding records a failed registration wrote", "project", project, "err", strings.Join(failed, "; "))
		onLine("warning: the cert binding records this deploy wrote before the failure could not all be put back as they were: " + strings.Join(failed, "; "))
	}
	if putBack {
		s.reconcileEdgeForCertBindings(ctx, project)
	}
}

// sameCertBindingRecord reports whether writing b over a (SaveCertBinding) leaves a's values as they are.
func sameCertBindingRecord(a, b cfgstore.CertBinding) bool {
	return cfgstore.NormalHostname(a.Hostname) == cfgstore.NormalHostname(b.Hostname) &&
		filepath.Clean(a.SyncDirRel) == filepath.Clean(b.SyncDirRel) && a.Required == b.Required && a.CA == b.CA
}

// certBindingRecordsOf returns project's cert-binding records (none without a cert store).
func (s *Server) certBindingRecordsOf(project string) ([]cfgstore.CertBinding, error) {
	if s.cfgStore == nil {
		return nil, nil
	}
	return s.cfgStore.CertBindings(project)
}

// certBindingsWithRows returns the mooring.yaml cert bindings among rows that have a record
// (definitionCertBinding, under either name), as service + " " + hostname (cfgstore.NormalHostname).
func certBindingsWithRows(rows []cfgstore.CertBinding) map[string]bool {
	out := map[string]bool{}
	for _, cb := range rows {
		if service, ok := certBindingService(cb); ok {
			out[service+" "+cfgstore.NormalHostname(cb.Hostname)] = true
		}
	}
	return out
}

// dropDefinitionCertBinding removes the row saveDefinitionCertBinding wrote for service's cert binding on
// hostname (also one an older release wrote under the old name), and returns the rows it removed. Rows
// the legacy form saved are left, as a deploy's prune leaves them.
func (s *Server) dropDefinitionCertBinding(ctx context.Context, project, service, hostname string) ([]cfgstore.CertBinding, error) {
	return s.cfgStore.PruneCertBindings(ctx, project, func(cb cfgstore.CertBinding) bool {
		return rowOfBinding(cb, service, hostname)
	})
}

// rowOfBinding reports whether cb is the row a deploy wrote for service's cert binding on hostname, under
// either name (definitionCertBinding).
func rowOfBinding(cb cfgstore.CertBinding, service, hostname string) bool {
	svc, ok := certBindingService(cb)
	return ok && svc == service && cfgstore.NormalHostname(cb.Hostname) == cfgstore.NormalHostname(hostname)
}

// registerDashboardCertBinding is what a deploy does for a cert binding the dashboard added to service:
// the row is written (saveDefinitionCertBinding) and the edge reconciled, so the edge starts issuing the
// certificate now. Copying it into the app and mounting it need the next deploy (generated compose).
// A row an older release wrote for the same binding under the old name goes once the new one is written.
func (s *Server) registerDashboardCertBinding(ctx context.Context, project, service string, cb definition.CertBinding) error {
	if s.cfgStore == nil {
		return nil
	}
	if err := s.saveDefinitionCertBinding(ctx, project, service, cb); err != nil {
		return err
	}
	key := certBindingKey(service, cb.Hostname)
	if _, err := s.cfgStore.PruneCertBindings(ctx, project, func(row cfgstore.CertBinding) bool {
		return row.BindingName != key && rowOfBinding(row, service, cb.Hostname)
	}); err != nil {
		// Intentional: not an error for the operator. The binding has its row; the old one names the same
		// app, service and hostname, and the next deploy removes it.
		s.log.Warn("dashboard cert binding: could not remove the row an older release wrote for it", "project", project, "service", service, "hostname", cb.Hostname, "err", err)
	}
	s.reconcileEdgeForCertBindings(ctx, project)
	return nil
}

// unregisterDashboardCertBinding removes the row of a cert binding the dashboard deleted from service
// (dropDefinitionCertBinding) and reconciles the edge when there was one, so the edge stops issuing the
// certificate and another app may route or bind the hostname. The certificate and key a deploy copied for
// it go too (removeCertCopy): those of each removed row, and those in service's managed cert dir for each of
// dropped, the hostnames of the definition entries the delete removed, whether a row was removed or not (a
// binding can have its copy without its row: one a deploy could not register, say). The app's running
// containers mount them until its next deploy. The copies go even when the rows could not be removed; that
// error is returned as it is, else a copy that could not be removed is an error wrapping errCopyNotRemoved.
func (s *Server) unregisterDashboardCertBinding(ctx context.Context, project, service, hostname string, dropped []string) error {
	var gone []cfgstore.CertBinding
	var rowErr error
	if s.cfgStore != nil {
		gone, rowErr = s.dropDefinitionCertBinding(ctx, project, service, hostname)
	}
	type certCopy struct{ dir, host string }
	var copies []certCopy
	for _, cb := range gone {
		// The row's sync dir is its binding's managed cert dir (rowOfBinding).
		copies = append(copies, certCopy{cb.SyncDirRel, cb.Hostname})
	}
	for _, h := range dropped {
		// h passed the definition's hostname check (never the form's value).
		copies = append(copies, certCopy{definition.ManagedCertDir(service, h), h})
	}
	rd := filepath.Clean(s.appRunDir(project))
	removed := map[string]bool{}
	var copyErr error
	for _, c := range copies {
		if removed[c.dir] {
			continue
		}
		removed[c.dir] = true
		if rerr := removeCertCopy(rd, c.dir); rerr != nil && copyErr == nil {
			copyErr = fmt.Errorf("cert binding for %s: %w", c.host, rerr)
		}
	}
	if len(gone) > 0 {
		s.reconcileEdgeForCertBindings(ctx, project)
	}
	if rowErr != nil {
		return rowErr
	}
	return copyErr
}

// failedDeployCertCleanupTimeout bounds dropFailedDeployCertBindings.
const failedDeployCertCleanupTimeout = time.Minute

// dropFailedDeployCertBindings is the clean-up of a deploy that failed after registering its cert bindings
// (registerCertBindings) and before any container of its version may run: its mooring.yaml is stored only once
// the new version runs, so the rows it wrote would outlive it. prev is project's rows as they were before the
// deploy registered its own.
//   - Each row of a mooring.yaml cert binding (definitionCertBinding) of project whose binding the stored
//     mooring.yaml doesn't have (none, when nothing is stored) goes, with the certificate and key copied for it:
//     the edge stops issuing the certificate, and another app may route or bind the hostname. The stored
//     mooring.yaml's bindings keep their rows and copies (one the deploy's prune removed stays removed), and so
//     do the bindings with a row in prev: an earlier deploy that started its version and failed afterwards
//     leaves its bindings, and that version's containers mount their copies.
//   - Each row it keeps that had one in prev gets prev's values back (putBackKeptCertBindingRecords): the deploy
//     rewrote it (a changed CA), and the running version's binding is the one before it.
//
// Rows the legacy form saved stay as they are. The edge is reconciled when a row went or was put back. It runs
// on a bounded context of its own, so a cancelled deploy still cleans up. What it could not do is logged and
// said in the deploy log (onLine); it never changes the deploy's outcome.
func (s *Server) dropFailedDeployCertBindings(ctx context.Context, project string, prev []cfgstore.CertBinding, onLine func(string)) {
	if s.cfgStore == nil || s.defStore == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), failedDeployCertCleanupTimeout)
	defer cancel()
	removed := s.removeFailedDeployCertBindings(ctx, project, certBindingsWithRows(prev), onLine)
	// Also when the removal above couldn't run: a row with a value in prev is the running version's either way.
	putBack := s.putBackKeptCertBindingRecords(ctx, project, prev, onLine)
	if removed || putBack {
		s.reconcileEdgeForCertBindings(ctx, project)
	}
}

// removeFailedDeployCertBindings is dropFailedDeployCertBindings' removal of the rows (and copies) of the
// bindings neither the stored mooring.yaml nor had (service + " " + hostname, certBindingsWithRows) has. It
// reports whether a row went.
func (s *Server) removeFailedDeployCertBindings(ctx context.Context, project string, had map[string]bool, onLine func(string)) bool {
	stored, err := s.defStore.Current(project)
	if err != nil {
		// Intentional: nothing is removed. Without the stored mooring.yaml, the bindings the running version
		// uses can't be told from the ones this deploy added, and removing theirs would take the key from
		// containers that use it.
		s.log.Warn("deploy: could not read the stored mooring.yaml to remove the cert bindings a failed deploy added", "project", project, "err", err)
		onLine("warning: the stored mooring.yaml could not be read, so the cert bindings this deploy added were kept: " + err.Error())
		return false
	}
	keep := map[string]bool{} // service + " " + hostname of each binding the stored mooring.yaml names
	if stored != nil {
		for _, name := range sortedServiceNames(stored) {
			for _, cb := range stored.Spec.Compose.Services[name].CertBindings {
				keep[name+" "+cfgstore.NormalHostname(cb.Hostname)] = true
			}
		}
	}
	gone, err := s.cfgStore.PruneCertBindings(ctx, project, func(cb cfgstore.CertBinding) bool {
		service, ok := certBindingService(cb)
		key := service + " " + cfgstore.NormalHostname(cb.Hostname)
		return ok && !keep[key] && !had[key]
	})
	if err != nil {
		s.log.Warn("deploy: could not remove the cert bindings a failed deploy added", "project", project, "err", err)
		onLine("warning: could not remove the cert bindings this deploy added: " + err.Error())
		return false
	}
	rd := filepath.Clean(s.appRunDir(project))
	for _, cb := range gone {
		onLine("removed the cert binding for " + cb.Hostname + " (the deploy failed, and the deployed mooring.yaml doesn't have it)")
		// The row's sync dir is its binding's managed cert dir (definitionCertBinding).
		if rerr := removeCertCopy(rd, cb.SyncDirRel); rerr != nil {
			s.log.Warn("deploy: could not remove the key copy of a cert binding the failed deploy added", "project", project, "hostname", cb.Hostname, "err", rerr)
			onLine("warning: the cert binding for " + cb.Hostname + " was removed, but " + rerr.Error())
		}
	}
	return len(gone) > 0
}

// putBackKeptCertBindingRecords gives each of project's rows of a mooring.yaml cert binding
// (definitionCertBinding) the values its row in prev had, when they differ: prev's row of the same name, else
// prev's row of the same binding under the other name (a deploy writes the row under certBindingKey and prunes
// the one an older release named). A row prev has none for is the deploy's own: left as it is. It reports
// whether it wrote a row; one it could not write is logged and said in the deploy log (onLine).
func (s *Server) putBackKeptCertBindingRecords(ctx context.Context, project string, prev []cfgstore.CertBinding, onLine func(string)) bool {
	byName := map[string]cfgstore.CertBinding{}
	byBinding := map[string]cfgstore.CertBinding{} // service + " " + hostname
	for _, p := range prev {
		service, ok := certBindingService(p)
		if !ok {
			continue
		}
		byName[p.BindingName] = p
		key := service + " " + cfgstore.NormalHostname(p.Hostname)
		if _, seen := byBinding[key]; !seen || p.BindingName == certBindingKey(service, p.Hostname) {
			byBinding[key] = p
		}
	}
	if len(byName) == 0 {
		return false
	}
	rows, err := s.cfgStore.CertBindings(project)
	if err != nil {
		s.log.Warn("deploy: could not put back the cert binding records a failed deploy changed", "project", project, "err", err)
		onLine("warning: the cert binding records this deploy changed could not all be put back as they were: " + err.Error())
		return false
	}
	wrote := false
	var failed []string
	for _, r := range rows {
		service, ok := certBindingService(r)
		if !ok {
			continue
		}
		p, had := byName[r.BindingName]
		if !had {
			p, had = byBinding[service+" "+cfgstore.NormalHostname(r.Hostname)]
		}
		if !had || sameCertBindingRecord(p, r) {
			continue
		}
		p.BindingName = r.BindingName
		if err := s.cfgStore.SaveCertBinding(ctx, project, p); err != nil {
			failed = append(failed, r.Hostname+": "+err.Error())
			continue
		}
		wrote = true
		onLine("put back the cert binding for " + r.Hostname + " as it was before this deploy (the deploy failed)")
	}
	if len(failed) > 0 {
		s.log.Warn("deploy: could not put back the cert binding records a failed deploy changed", "project", project, "err", strings.Join(failed, "; "))
		onLine("warning: the cert binding records this deploy changed could not all be put back as they were: " + strings.Join(failed, "; "))
	}
	return wrote
}

// reconcileEdgeForCertBindings asks the edge to pick up a changed cert-binding row. Best-effort, as for a
// deploy: the edge picks it up at its next reconcile.
func (s *Server) reconcileEdgeForCertBindings(ctx context.Context, project string) {
	if s.edgeRecon == nil {
		return
	}
	if err := s.edgeRecon.Reconcile(ctx); err != nil {
		s.log.Warn("edge not reconciled after a cert binding change (it picks it up later)", "project", project, "err", err)
	}
}

// certIssueWaitTimeout bounds how long a deploy waits for the managed edge to issue a
// cert_binding's ACME cert before giving up. HTTP-01 normally completes in seconds; the
// generous ceiling absorbs DNS propagation without holding a doomed deploy forever.
// A var (not const) so tests can shrink it.
var certIssueWaitTimeout = 150 * time.Second

// waitForCertBindings blocks until the managed edge has issued every cert_binding's
// leaf cert (ACME completes) or the timeout elapses, polling the edge's cert store and
// streaming progress. registerCertBindings has already told the edge to issue these
// subjects; this gives ACME the few seconds it needs so a SINGLE deploy finishes on its
// own — instead of the old fail-closed "re-deploy once it is issued" that forced the
// operator to deploy twice. On timeout it returns an actionable error (DNS / :80).
func (s *Server) waitForCertBindings(ctx context.Context, def *definition.Definition, onLine func(string)) error {
	root := s.caddyCertRoot
	if root == "" {
		root = defaultCaddyCertRoot
	}
	pending := map[string]bool{}
	for _, name := range sortedServiceNames(def) {
		for _, cb := range def.Spec.Compose.Services[name].CertBindings {
			pending[cb.Hostname] = true
		}
	}
	if len(pending) == 0 {
		return nil
	}
	sweep := func() {
		for h := range pending {
			if _, _, ok := findCaddyLeaf(root, h); ok {
				delete(pending, h)
				onLine("edge issued the TLS cert for " + h)
			}
		}
	}
	sweep()
	if len(pending) == 0 {
		return nil
	}
	for h := range pending {
		onLine("waiting for the edge to issue the TLS cert for " + h + " via ACME (automatic; up to " + certIssueWaitTimeout.String() + ")…")
	}
	wctx, cancel := context.WithTimeout(ctx, certIssueWaitTimeout)
	defer cancel()
	tick := time.NewTicker(3 * time.Second)
	defer tick.Stop()
	ticks := 0
	for {
		select {
		case <-wctx.Done():
			var still []string
			for h := range pending {
				still = append(still, h)
			}
			sort.Strings(still)
			return fmt.Errorf("the edge did not issue the TLS cert for %s within %s — check that the hostname's DNS points at this server and that :80/:443 are reachable from the internet (Let's Encrypt HTTP-01), then re-deploy", strings.Join(still, ", "), certIssueWaitTimeout)
		case <-tick.C:
			sweep()
			if len(pending) == 0 {
				return nil
			}
			// Heartbeat ~every 15s so the deploy's streaming connection never goes
			// idle long enough for the browser/edge proxy to drop it ("network error").
			if ticks++; ticks%5 == 0 {
				var still []string
				for h := range pending {
					still = append(still, h)
				}
				sort.Strings(still)
				onLine(fmt.Sprintf("still waiting for the edge to issue %s … (%ds elapsed)", strings.Join(still, ", "), ticks*3))
			}
		}
	}
}

// syncCertBindings copies each cert_binding's issued leaf cert+key from the edge's
// store into the app's managed cert dir (tls.crt and tls.key 0644, the directory 0755), never
// through a link. waitForCertBindings runs first, so by here the leaf should exist; the
// not-issued error remains as a fail-closed backstop.
//
// Every copy (deploy and certificate renewal) first checks every binding against the dashboard's and
// the other apps' hostnames, so one stored before that check existed copies no key; a refused
// binding also loses the copy an earlier deploy made (removeRefusedCopy). Here every binding is
// checked before any is copied, and the first problem fails the deploy. def's metadata.slug is the
// app (loadRepoDefinition sets it to the app's registration slug), and its routes are the ones the app
// routes itself (defCertBindingConflict).
func (s *Server) syncCertBindings(rd string, def *definition.Definition) error {
	ctx := context.Background()
	own := defRouteHosts(def)
	var first error
	for _, name := range sortedServiceNames(def) {
		for _, cb := range def.Spec.Compose.Services[name].CertBindings {
			err := s.certBindingConflictOwn(ctx, def.Metadata.Slug, cb.Hostname, own)
			if err == nil {
				continue
			}
			// Every refused binding loses its copy; the deploy reports the first problem.
			if _, err = removeRefusedCopy(rd, name, cb.Hostname, err); first == nil {
				first = err
			}
		}
	}
	if first != nil {
		return first
	}
	root := s.certRoot()
	for _, name := range sortedServiceNames(def) {
		for _, cb := range def.Spec.Compose.Services[name].CertBindings {
			if err := copyCertBinding(rd, root, name, cb.Hostname); err != nil {
				return err
			}
		}
	}
	return nil
}

// certCopyProblem is a cert binding a renewal did not copy: refused (Removed: its earlier copy is
// gone), or its certificate could not be read or written.
type certCopyProblem struct {
	Service, Host    string
	Refused, Removed bool
	Err              error
}

// renewCertBindings is syncCertBindings for a renewal: each binding on its own, so a refused one, or
// one whose certificate the edge doesn't hold, doesn't keep the app's other bindings from their
// renewed certificates, and judged on the app's stored routes (certBindingConflict). It returns the
// bindings it did not copy.
//
// A binding is copied only while it has its row (rowOfBinding: under its name, or the name an older release
// gave it). The stored mooring.yaml can still name a binding whose row is gone (a deploy that dropped it
// removed the row and the copy, then failed before storing its mooring.yaml), and nothing refuses other
// apps that hostname any more. Such a binding is refused and loses its copy. When the rows can't be read,
// nothing is copied or removed.
func (s *Server) renewCertBindings(ctx context.Context, project, rd string, def *definition.Definition) []certCopyProblem {
	var rows []cfgstore.CertBinding
	if s.cfgStore != nil {
		var err error
		// Read in full (the rows closed) before any other statement runs.
		if rows, err = s.cfgStore.CertBindings(project); err != nil {
			var out []certCopyProblem
			for _, name := range sortedServiceNames(def) {
				for _, cb := range def.Spec.Compose.Services[name].CertBindings {
					out = append(out, certCopyProblem{Service: name, Host: cb.Hostname, Err: fmt.Errorf("cert_binding %q: could not read the app's cert bindings: %w", cb.Hostname, err)})
				}
			}
			return out
		}
	}
	hasRow := func(service, host string) bool {
		return slices.ContainsFunc(rows, func(cb cfgstore.CertBinding) bool { return rowOfBinding(cb, service, host) })
	}
	root := s.certRoot()
	var out []certCopyProblem
	for _, name := range sortedServiceNames(def) {
		for _, cb := range def.Spec.Compose.Services[name].CertBindings {
			err := certBindingNotRegistered(cb.Hostname)
			if hasRow(name, cb.Hostname) {
				err = s.certBindingConflict(ctx, project, cb.Hostname)
			}
			if err != nil {
				removed, perr := removeRefusedCopy(rd, name, cb.Hostname, err)
				out = append(out, certCopyProblem{Service: name, Host: cb.Hostname, Refused: isCertBindingRefusal(err), Removed: removed, Err: perr})
				continue
			}
			if err := copyCertBinding(rd, root, name, cb.Hostname); err != nil {
				out = append(out, certCopyProblem{Service: name, Host: cb.Hostname, Err: err})
			}
		}
	}
	return out
}

// certBindingNotRegistered is a renewal's refusal of a mooring.yaml cert binding that has no row.
func certBindingNotRegistered(host string) error {
	return &certBindingRefusal{fmt.Sprintf("cert_binding %q is not registered for this app (a deploy that removed it from mooring.yaml failed, or it could not be registered)", host)}
}

// certRoot is the managed edge's certificate store.
func (s *Server) certRoot() string {
	if s.caddyCertRoot == "" {
		return defaultCaddyCertRoot
	}
	return s.caddyCertRoot
}

// copyCertBinding copies host's issued leaf cert and key from the edge's store root into service's
// managed cert dir in rd (tls.crt and tls.key 0644, the directory 0755), never through a link.
func copyCertBinding(rd, root, service, host string) error {
	crt, key, ok := findCaddyLeaf(root, host)
	if !ok {
		return fmt.Errorf("service %q: the edge has not issued the TLS cert for %s yet — re-deploy once it is issued", service, host)
	}
	cdata, err := os.ReadFile(crt) // #nosec G304 -- findCaddyLeaf: <cert root>/<issuer dir>/<host>/<host>.crt, a regular file; host passed the definition's hostname check
	if err != nil {
		return fmt.Errorf("service %q cert %s: %w", service, host, err)
	}
	kdata, err := os.ReadFile(key) // #nosec G304 -- as the cert above: <cert root>/<issuer dir>/<host>/<host>.key
	if err != nil {
		return fmt.Errorf("service %q cert %s: %w", service, host, err)
	}
	dir := filepath.Join(rd, filepath.FromSlash(definition.ManagedCertDir(service, host)))
	rel, err := runDirRel(dir, rd)
	if err != nil {
		return fmt.Errorf("service %q cert dir escapes the run dir", service)
	}
	// The cert dir is bind-mounted into the container, so its non-root user must
	// be able to TRAVERSE it. EnsureDir also sets the mode of a dir that already exists,
	// fixing a stale 0700 left by an older deploy (the run dir is not wiped between
	// deploys). The 0700 run dir keeps the host out.
	if err := safefs.EnsureDir(rd, rel, 0o755); err != nil {
		return fmt.Errorf("service %q cert dir: %w", service, err)
	}
	if err := atomicWrite(filepath.Join(dir, "tls.crt"), cdata, 0o644, rd); err != nil {
		return fmt.Errorf("service %q cert: %w", service, err)
	}
	// 0644: the cert-binding app (e.g. emqx) reads this key as its own non-root
	// user from the bind mount; confined on-host by the 0700 run dir.
	if err := atomicWrite(filepath.Join(dir, "tls.key"), kdata, 0o644, rd); err != nil {
		return fmt.Errorf("service %q cert key: %w", service, err)
	}
	return nil
}

// removeRefusedCopy removes the tls.crt and tls.key an earlier copy left in service's managed cert dir
// for host when err is a refusal. It reports whether they are gone, and returns err, saying so when
// they could not be removed. Only those two files go, through safefs: a link on the way or in their
// place is refused and left, never followed. A check that could not be made (not a refusal) removes
// nothing.
func removeRefusedCopy(rd, service, host string, err error) (bool, error) {
	if !isCertBindingRefusal(err) {
		return false, err
	}
	if rerr := removeCertCopy(rd, definition.ManagedCertDir(service, host)); rerr != nil {
		return false, fmt.Errorf("%w; %w", err, rerr)
	}
	return true, err
}

// errCopyNotRemoved starts removeCertCopy's error.
var errCopyNotRemoved = errors.New("the copy already in the app directory could not be removed")

// removeCertCopy removes the tls.crt and tls.key a cert-binding copy left in dir, a binding's managed cert
// dir in the run dir rd. Only those two files go, through safefs: a link on the way or in their place is
// refused and left, never followed. A file (or folder, or run dir) that isn't there is fine. The error
// (errCopyNotRemoved) names what could not be removed.
func removeCertCopy(rd, dir string) error {
	var failed []string
	for _, f := range []string{"tls.crt", "tls.key"} {
		if rerr := safefs.Remove(rd, dir+"/"+f); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
			failed = append(failed, rerr.Error())
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("%w: %s", errCopyNotRemoved, strings.Join(failed, "; "))
	}
	return nil
}

// definitionCertBinding reports whether cb is a row registerCertBindings writes for a mooring.yaml
// cert binding: its binding name and its sync dir are the ones a service and cb's hostname give. The
// name is certBindingKey's, or legacyCertBindingKey's for a row an older release wrote (until a deploy or
// a dashboard save of the binding renames it).
// The legacy form names a binding and picks its folder itself, so its rows don't match (unless one was
// typed to look exactly like this; registerCertBindings would overwrite that row anyway).
func definitionCertBinding(cb cfgstore.CertBinding) bool {
	_, ok := certBindingService(cb)
	return ok
}

// certBindingService is the service whose mooring.yaml cert binding cb is the row of (definitionCertBinding).
func certBindingService(cb cfgstore.CertBinding) (string, bool) {
	rest, ok := strings.CutPrefix(cb.SyncDirRel, ".mooring/certs/")
	if !ok {
		return "", false
	}
	service, _, ok := strings.Cut(rest, "/")
	if !ok || service == "" || cb.SyncDirRel != definition.ManagedCertDir(service, cb.Hostname) ||
		(cb.BindingName != certBindingKey(service, cb.Hostname) && cb.BindingName != legacyCertBindingKey(service, cb.Hostname)) {
		return "", false
	}
	return service, true
}

// findCaddyLeaf locates <root>/<issuer>/<host>/<host>.{crt,key} across issuer dirs
// (the issuer subdir name depends on the ACME CA, so we scan rather than hardcode it).
func findCaddyLeaf(root, host string) (crt, key string, ok bool) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return "", "", false
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		c := filepath.Join(root, e.Name(), host, host+".crt")
		k := filepath.Join(root, e.Name(), host, host+".key")
		if isRegularFile(c) && isRegularFile(k) {
			return c, k, true
		}
	}
	return "", "", false
}

func isRegularFile(p string) bool {
	fi, err := os.Lstat(p) // #nosec G703 -- p is the edge's cert store root + a cert binding hostname (validateCertBinding: hostname grammar, no "/" or "..")
	return err == nil && fi.Mode().IsRegular()
}

// certBindingKey is the cert-store binding name of service's mooring.yaml cert binding on hostname: the
// service, "_AT_", and the hostname with its dots as underscores. The store's key grammar is
// [A-Za-z0-9_-]; a service name is [a-z0-9_-] and a hostname [a-z0-9.-], neither with a capital and a
// hostname without "_", so the name's first capital starts the "AT" and the name reads back to exactly one
// service and hostname: two bindings never share a row. Having a capital, it is never a name
// legacyCertBindingKey gave.
func certBindingKey(service, hostname string) string {
	return service + "_AT_" + strings.ReplaceAll(cfgstore.NormalHostname(hostname), ".", "_")
}

// legacyCertBindingKey is the name releases before v0.38.0 gave the row. It is not one name per binding
// ("web" on mqtt.example.com and "web-mqtt" on example.com both got web-mqtt-example-com, and the second
// row overwrote the first), so it is only read: a row under it is recognised (definitionCertBinding) until
// the app's next deploy, or a dashboard save of the binding, writes the row under certBindingKey.
func legacyCertBindingKey(service, hostname string) string {
	return service + "-" + strings.ReplaceAll(hostname, ".", "-")
}

// sortedServiceNames returns the stack's service names in deterministic order.
func sortedServiceNames(def *definition.Definition) []string {
	names := make([]string, 0, len(def.Spec.Compose.Services))
	for n := range def.Spec.Compose.Services {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// defBindSources is every run_dir-relative bind source declared across the stack's
// services (named volumes excluded — Docker manages those).
func defBindSources(def *definition.Definition) []string {
	var out []string
	for _, svc := range def.Spec.Compose.Services {
		for _, v := range svc.Volumes {
			if v.Source != "" && v.Name == "" {
				out = append(out, v.Source)
			}
		}
	}
	return out
}

// materializeBindDirs pre-creates each bind source as a Mooring-owned directory under
// the run dir BEFORE `docker compose up`, so a missing bind isn't created by the Docker
// daemon as root. A link anywhere on the path is refused (a container could plant one or
// swap a directory for one); an existing non-directory (a file, a socket) is left untouched.
func materializeBindDirs(rd string, binds []string) error {
	for _, src := range binds {
		if src == "" {
			continue
		}
		rel, err := runDirRel(filepath.Join(rd, filepath.FromSlash(src)), rd)
		if err != nil {
			return fmt.Errorf("bind source %q escapes the app directory", src)
		}
		if fi, err := safefs.Lstat(rd, rel); err == nil && !fi.IsDir() && fi.Mode()&fs.ModeSymlink == 0 {
			continue
		}
		// 0755 (traversable): a bind-mounted dir must be enterable by the container's
		// non-root user. It's a subdir of the 0700 run dir, so the host stays confined.
		// EnsureDir sets the mode of an existing dir too, so a stale 0700 from an older
		// deploy (the run dir isn't wiped) doesn't persist → "permission denied". It refuses
		// a link on the way or at the bind source itself, and reports any other problem.
		if err := safefs.EnsureDir(rd, rel, 0o755); err != nil {
			return fmt.Errorf("bind source %q: %w", src, err)
		}
	}
	return nil
}

// defHasBuild reports whether any service builds from source (→ compose --build).
func defHasBuild(def *definition.Definition) bool {
	for _, svc := range def.Spec.Compose.Services {
		if svc.Build != nil {
			return true
		}
	}
	return false
}

// nestedMooringFile returns the first (git order) repo path below the root whose file name is
// mooring*.yaml / mooring*.yml, or "" when there is none.
func nestedMooringFile(files []string) string {
	for _, f := range files {
		f = strings.TrimPrefix(f, "./")
		if !strings.Contains(f, "/") {
			continue
		}
		base := path.Base(f)
		if strings.HasPrefix(base, "mooring") && (strings.HasSuffix(base, ".yaml") || strings.HasSuffix(base, ".yml")) {
			return f
		}
	}
	return ""
}

// topLevelSet is the set of a repo's top-level file names (for stack detection).
func topLevelSet(files []string) map[string]bool {
	top := map[string]bool{}
	for _, f := range files {
		f = strings.TrimPrefix(f, "./")
		if f == "" || strings.Contains(f, "/") {
			continue // only top-level entries signal the stack
		}
		top[f] = true
	}
	return top
}

// filesInDir is the set of file names directly under dir (for stack detection of a
// build.dir subdir). dir=="" means the repo top level. Nested files are ignored —
// detection keys off the manifests that sit at the build root (go.mod, package.json…).
func filesInDir(files []string, dir string) map[string]bool {
	dir = strings.Trim(strings.TrimPrefix(dir, "./"), "/")
	if dir == "" {
		return topLevelSet(files)
	}
	prefix := dir + "/"
	set := map[string]bool{}
	for _, f := range files {
		f = strings.TrimPrefix(f, "./")
		rest, ok := strings.CutPrefix(f, prefix)
		if !ok || rest == "" || strings.Contains(rest, "/") {
			continue // only entries directly under dir signal the stack
		}
		set[rest] = true
	}
	return set
}
