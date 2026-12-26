package builder

import (
	"context"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/daboss2003/mooring/internal/cfgfile"
)

// ServesDirAsIs reports whether the service's image is nginx serving build.dir as committed: the static
// builder with no install or build step. With either step it serves only build.output.
func ServesDirAsIs(s Spec, files map[string]bool) bool {
	b, err := Resolve(s, files)
	if err != nil || b.Name() != "static" {
		return false
	}
	return strings.TrimSpace(s.Build) == "" && strings.TrimSpace(s.Install) == ""
}

// maxKeyReads is how many key-looking files ExposedFiles reads to look for a private key.
const maxKeyReads = 20

// exposedKind is what the name of a file says about it.
type exposedKind int

const (
	notExposed exposedKind = iota
	exposedByName
	keyFile      // .pem .key .p8 id_rsa id_dsa id_ecdsa id_ed25519: listed when it holds a private key
	maybeKeyFile // any other id_* but *.pub: the same, read after the keyFile ones
)

var sqlSuffixes = []string{".sql", ".sql.gz", ".sql.bz2", ".sql.xz", ".sql.zst", ".sql.zip", ".sql.7z"}

func exposedKindOf(rel string) exposedKind {
	base := strings.ToLower(path.Base(rel))
	if base == ".env" || strings.HasPrefix(base, ".env.") &&
		!strings.HasSuffix(base, ".example") && !strings.HasSuffix(base, ".sample") && !strings.HasSuffix(base, ".template") {
		return exposedByName
	}
	for _, s := range sqlSuffixes {
		if strings.HasSuffix(base, s) {
			return exposedByName
		}
	}
	switch path.Ext(base) {
	case ".p12", ".pfx", ".jks", ".ppk":
		return exposedByName
	case ".pem", ".key", ".p8":
		return keyFile
	}
	switch base {
	case "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519":
		return keyFile
	}
	if strings.HasPrefix(base, "id_") && !strings.HasSuffix(base, ".pub") {
		return maybeKeyFile
	}
	return notExposed
}

// Exposure is what ExposedFiles found.
type Exposure struct {
	Paths      []string // repo-relative, sorted
	Unchecked  string   // why the ignore file was not applied to Paths, the end of a sentence about it; "" when it was
	Incomplete []string // why some files were not checked, each the end of a sentence about the check; none when all were
}

// ExposedFiles lists the committed files that the image of a static service with no build step (ServesDirAsIs)
// serves and that are not meant to be public: .env files (not .example, .sample or .template ones), SQL dumps,
// key stores, and key files that hold a private key. files is the commit's file list, dir the service's
// build.dir, dockerignore the ignore file the build reads (what it keeps out of the build context is not
// served), read a file's content at the commit. At most maxKeyReads files are read (past that, Incomplete says
// so); one that can't be read is left out.
//
// When the ignore file is past one of the limits the matcher takes on (maxIgnorePatterns and the others),
// Unchecked says which and the paths are listed as if it kept nothing out (UncheckedExposureWarning).
//
// When ctx ends before the check is done, err is ctx's error and the Exposure is what was found by then
// (IncompleteExposureWarning): every file named like a secret if the ignore file was not applied yet, and the key
// files read by then that hold a private key. Any other error means nothing can be said: Docker refuses the
// ignore file too (the build fails on it).
func ExposedFiles(ctx context.Context, dir string, files []string, dockerignore []byte, read func(rel string) ([]byte, error)) (Exposure, error) {
	under, err := underDir(dir)
	if err != nil {
		return Exposure{}, err
	}
	var named, keys []string
	kinds := map[string]exposedKind{}
	for _, f := range files {
		if !under(f) {
			continue
		}
		switch k := exposedKindOf(f); k {
		case exposedByName:
			named = append(named, f)
		case keyFile, maybeKeyFile:
			keys = append(keys, f)
			kinds[f] = k
		}
	}
	if len(named) == 0 && len(keys) == 0 {
		return Exposure{}, nil
	}
	var e Exposure
	keptNamed, keptKeys, err := keptBy(ctx, dockerignore, named, keys)
	var limit *ignoreLimitError
	switch {
	case errors.As(err, &limit):
		// Intentional: fail closed. Docker applies a file of any size, so what it keeps out can't be told: every
		// candidate is listed.
		e.Unchecked = limit.why
	case err != nil && ctx.Err() != nil && errors.Is(err, ctx.Err()):
		sort.Strings(named)
		return Exposure{Paths: named}, err
	case err != nil:
		return Exposure{}, err
	default:
		named, keys = keptNamed, keptKeys
	}
	e.Paths = named
	sort.Slice(keys, func(i, j int) bool {
		if kinds[keys[i]] != kinds[keys[j]] {
			return kinds[keys[i]] < kinds[keys[j]]
		}
		return keys[i] < keys[j]
	})
	if len(keys) > maxKeyReads {
		e.Incomplete = []string{fmt.Sprintf("it reads at most %d of the %d files that may hold a private key", maxKeyReads, len(keys))}
	}
	for i, f := range keys {
		if i == maxKeyReads {
			break
		}
		if err := ctx.Err(); err != nil {
			sort.Strings(e.Paths)
			return e, err
		}
		b, err := read(f)
		if err != nil && ctx.Err() != nil {
			// A read ctx cut off says nothing about the file: the check is incomplete, not clean.
			sort.Strings(e.Paths)
			return e, ctx.Err()
		}
		if err == nil && cfgfile.HasPrivateKey(b) {
			e.Paths = append(e.Paths, f)
		}
	}
	sort.Strings(e.Paths)
	return e, nil
}

// keptBy is named and keys without what the ignore file keeps out of the build context, within ignoreTime.
func keptBy(ctx context.Context, dockerignore []byte, named, keys []string) ([]string, []string, error) {
	ig, err := parseDockerignore(dockerignore)
	if err != nil {
		return nil, nil, err
	}
	ig.deadline = time.Now().Add(ignoreTime)
	kept := func(list []string) ([]string, error) {
		var out []string
		for _, f := range list {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			ex, err := ig.excluded(f)
			if err != nil {
				return nil, err
			}
			if !ex {
				out = append(out, f)
			}
		}
		return out, nil
	}
	if named, err = kept(named); err != nil {
		return nil, nil, err
	}
	if keys, err = kept(keys); err != nil {
		return nil, nil, err
	}
	return named, keys, nil
}

// underDir is whether a repo path is under dir, the source of the static image's COPY (relative to the build
// context, the repository root; "" or "." = all of it), or is a file dir names: COPY copies a file its source
// matches into the destination folder. COPY takes a wildcard source, so each of dir's segments is matched as a
// path.Match pattern (build.dir "*" serves the files at the root too).
func underDir(dir string) (func(rel string) bool, error) {
	dir = cleanDir(dir)
	if dir == "" {
		return func(string) bool { return true }, nil
	}
	segs := strings.Split(dir, "/")
	for _, s := range segs {
		if _, err := path.Match(s, ""); err != nil {
			return nil, fmt.Errorf("build.dir: %w", err)
		}
	}
	return func(rel string) bool {
		parts := strings.Split(rel, "/")
		if len(parts) < len(segs) {
			return false
		}
		for i, s := range segs {
			if ok, _ := path.Match(s, parts[i]); !ok {
				return false
			}
		}
		return true
	}, nil
}

// cleanDir is build.dir as underDir reads it: a path from the repository root, "" for the root.
func cleanDir(dir string) string {
	return strings.TrimPrefix(path.Clean("/"+dir), "/")
}

// ServedFolder is the folder whose files ExposedFiles needs for build.dir dir: dir as ExposedFiles reads it, cut
// before its first segment that holds a COPY wildcard (* ? [ or \); "" is the repository root. When dir names a
// file, ExposedFiles needs that file alone.
func ServedFolder(dir string) string {
	dir = cleanDir(dir)
	if i := strings.IndexAny(dir, `*?[\`); i >= 0 {
		dir = dir[:i]
		if j := strings.LastIndexByte(dir, '/'); j >= 0 {
			return dir[:j]
		}
		return ""
	}
	return dir
}

// maxExposedListed is how many paths ExposureWarning names.
const maxExposedListed = 10

// ExposureWarning is the deploy-log line about paths (ExposedFiles) for service, "" when there are none.
// A path is the repository's: every control character in it (C0, DEL, C1, U+2028, U+2029) and every byte that
// is not UTF-8 is written as '?', so it can't break the line or carry a terminal escape.
func ExposureWarning(service string, paths []string) string {
	if len(paths) == 0 {
		return ""
	}
	return fmt.Sprintf("warning: service %q (static, no build step) serves these repository files as they are: %s. "+
		"Remove them from the repository, list them in .dockerignore, or set build.dir to the folder to publish.", service, exposedList(paths))
}

// UncheckedExposureWarning is ExposureWarning for paths ExposedFiles listed without the .dockerignore, unchecked
// being why.
func UncheckedExposureWarning(service string, paths []string, unchecked string) string {
	if len(paths) == 0 {
		return ""
	}
	return fmt.Sprintf("warning: service %q (static, no build step) may serve these repository files as they are: %s. "+
		"Mooring could not check them against the .dockerignore: %s. "+
		"Remove them from the repository, make the .dockerignore smaller, or set build.dir to the folder to publish.", service, exposedList(paths), unchecked)
}

// IncompleteExposureWarning is the line for a check that did not cover every file: paths are the files found,
// unchecked why the .dockerignore was not applied to them ("" when it was, or when there are none), incomplete
// (not empty) why some files were not checked.
func IncompleteExposureWarning(service string, paths []string, unchecked string, incomplete []string) string {
	why := strings.Join(incomplete, "; ")
	if len(paths) == 0 {
		return fmt.Sprintf("warning: service %q (static, no build step) serves repository files as they are, and Mooring's check of which of them should not be public is incomplete (%s). "+
			"Remove secrets from the repository, or set build.dir to the folder to publish.", service, why)
	}
	var ignore string
	if unchecked != "" {
		ignore = "Mooring could not check them against the .dockerignore: " + unchecked + ". "
	}
	return fmt.Sprintf("warning: service %q (static, no build step) may serve these repository files as they are: %s. %s"+
		"Mooring's check is incomplete (%s), so there may be others. "+
		"Remove them and any other secrets from the repository, or set build.dir to the folder to publish.", service, exposedList(paths), ignore, why)
}

// exposedList is the first maxExposedListed paths, printable, and how many more there are.
func exposedList(paths []string) string {
	shown := paths
	if len(shown) > maxExposedListed {
		shown = shown[:maxExposedListed]
	}
	names := make([]string, len(shown))
	for i, p := range shown {
		names[i] = printablePath(p)
	}
	list := strings.Join(names, ", ")
	if n := len(paths) - len(shown); n > 0 {
		list += fmt.Sprintf(" and %d more", n)
	}
	return list
}

func printablePath(p string) string {
	var b strings.Builder
	for i := 0; i < len(p); {
		r, n := utf8.DecodeRuneInString(p[i:])
		if r < 0x20 || r == 0x7f || r >= 0x80 && r <= 0x9f || r == 0x2028 || r == 0x2029 || r == utf8.RuneError && n == 1 {
			b.WriteByte('?')
		} else {
			b.WriteString(p[i : i+n])
		}
		i += n
	}
	return b.String()
}
