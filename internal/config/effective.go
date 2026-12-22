package config

import "errors"

// The effective config (v0.37.0): config.yaml merged with the dashboard settings document.
//
// CONTRACT (frozen by the main thread; implement against it, never change a signature):
//
//   - File phase: Load / Parse / ParseNamed accept a file whose only problems are (a) a missing value
//     of a Movable key that the effective config requires (edge.acme_email / edge.acme_ca in managed
//     mode) or (b) a rule that needs a Movable key the file does not set (admin.subdomain needs
//     edge.base_domain; a catch_all needs dns01; edge.client_ip_header needs edge.trusted_proxies; …).
//     Every other refusal is unchanged; the pinned corpus (testdata/accept_reject_corpus.json) changes
//     only by those deliberate, recorded exceptions.
//   - Rules added in v0.37.0 on keys older releases took any value of (ranges, URL and address forms,
//     quiet hours): a config.yaml value that breaks one is corrected to the nearest bound or kept, with
//     a load warning; a document value that breaks one is refused (newRules in config.go).
//   - Effective phase: Effective merges and runs every check. A refusal caused by a value from the
//     document names the key and says it is set in the dashboard settings; no message shows a value.
//     A document value config.yaml overrides is still checked against the rules on that value alone.
//   - A settings document is YAML in config.yaml's shape holding only Movable paths, each whole.
//     In a document, a dns01 object (edge.dns01, an edge.base_domains entry's dns01) holds only
//     `credential: NAME`, and edge.trusted_proxies is [] or [cloudflare]. ParseDocument enforces it.
//   - Documents written by DocumentSet / DocumentUnset are canonical: keys in Movable order, a
//     stable encoding, so equal settings give equal bytes.

// MaxDocumentBytes caps a settings document (the same as settingsstore.MaxDocBytes).
const MaxDocumentBytes = 256 << 10

// ErrDocument is wrapped by every refusal of a settings document (not YAML, a key that is not
// Movable, a value form a document may not hold, over MaxDocumentBytes). The message names the key
// path, never a value.
var ErrDocument = errors.New("settings document refused")

// SourceKind is where an effective value comes from.
type SourceKind int

const (
	SourceDefault   SourceKind = iota // neither config.yaml nor the document sets it
	SourceFile                        // config.yaml sets it (it wins)
	SourceDashboard                   // the settings document sets it and config.yaml doesn't
)

// Source is where one Movable path's effective value comes from.
type Source struct {
	Kind       SourceKind
	Line       int  // 1-based config.yaml line, for SourceFile
	Overridden bool // SourceFile and the document also sets it (the document's value is ignored)
}

// Sources maps every Movable path to its Source.
type Sources map[string]Source

// ParseDocument checks a settings document (nil or empty: no settings) and returns its Movable
// paths in Movable order. Error wraps ErrDocument.
func ParseDocument(doc []byte) ([]string, error) {
	d, err := parseDocument(doc)
	if err != nil {
		return nil, err
	}
	return d.paths, nil
}

// Effective returns the config the service runs: config.yaml (fileRaw, as read; file is its name
// for messages) with the document's value for every Movable path config.yaml doesn't set, defaults
// for the rest, dns01 credentials resolved, validated in full. doc nil or empty = no settings. A
// refused result's error is like ParseNamed's (*yamldiag.Diagnostics for a problem in the file).
func Effective(fileRaw, doc []byte, file string) (*Config, Sources, error) {
	return effective(fileRaw, doc, file)
}

// Overridden is a problem of a document value config.yaml overrides: not in force, so a start runs
// without it (EffectiveAtStart), while a save, a check or a reload refuses it (Effective).
type Overridden struct {
	Key string // the document's key (a Movable path) config.yaml overrides
	Msg string // the problem, worded as Effective's refusal words it
}

// EffectiveAtStart is Effective for a service start. When every problem belongs to a document value
// config.yaml overrides, it returns the effective config (those values are not in it) and the
// problems in overridden, for the caller to log; any other problem refuses as Effective does.
//
// Intentional (owner decision, v0.37.0): a hand edit of config.yaml followed by a restart must not
// stop the service over a value that isn't in force. Saves, config check, config edit and reloads
// keep refusing it (Effective), so it can't be stored or come into force unnoticed.
func EffectiveAtStart(fileRaw, doc []byte, file string) (c *Config, src Sources, overridden []Overridden, err error) {
	return effectiveWith(fileRaw, doc, file, true)
}

// EffectiveAfterRemoval is Effective for storing newDoc in place of oldDoc. When newDoc only removes
// values oldDoc sets, it is accepted if a start would run on it (EffectiveAtStart) and every problem
// left of a value config.yaml overrides was already there in oldDoc; any other change is judged by
// Effective.
//
// Intentional (owner decision, v0.37.0): removing one of several dashboard values config.yaml
// overrides that break a rule must not be refused because of the others ("removals always
// allowed"); other saves stay refused while such a value is stored.
func EffectiveAfterRemoval(fileRaw, oldDoc, newDoc []byte, file string) (*Config, Sources, error) {
	return effectiveAfterRemoval(fileRaw, oldDoc, newDoc, file)
}

// DocumentGet returns the YAML text of path's value in doc ("30m", "true", "[cloudflare]", a block
// for a list of objects) and whether doc sets it. path must be Movable.
func DocumentGet(doc []byte, path string) (string, bool, error) {
	return documentGet(doc, path)
}

// DocumentSet returns doc with path set to the value written as YAML text in valueYAML, canonical.
// The result passes ParseDocument (else the error wraps ErrDocument); it is not validated against
// config.yaml — call Effective for that.
func DocumentSet(doc []byte, path, valueYAML string) ([]byte, error) {
	return documentSet(doc, path, valueYAML)
}

// DocumentUnset returns doc without path, canonical. Unsetting a path doc doesn't set is no error.
func DocumentUnset(doc []byte, path string) ([]byte, error) {
	return documentUnset(doc, path)
}

// DocumentChanged returns the Movable paths whose value differs between two documents (set in one
// only, or set to different values), in Movable order.
func DocumentChanged(oldDoc, newDoc []byte) ([]string, error) {
	return documentChanged(oldDoc, newDoc)
}

// DocumentExport returns doc as a config.yaml fragment for `settings export` and the dashboard's
// export: the document's keys in config.yaml's shape, a key config.yaml also sets commented out with
// "# overridden by config.yaml". fileRaw may be nil.
func DocumentExport(doc, fileRaw []byte) ([]byte, error) {
	return documentExport(doc, fileRaw)
}

// DocumentFromFile returns a document with every Movable path that fileRaw sets, with its value
// (for `mooring settings adopt`), and those paths. A dns01 object with an inline api_token is not
// taken (it can't be expressed in a document) and is listed in skipped.
func DocumentFromFile(fileRaw []byte) (doc []byte, paths, skipped []string, err error) {
	return documentFromFile(fileRaw)
}
