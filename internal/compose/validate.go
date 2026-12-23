package compose

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// Violation is one rejected construct, line-anchored where possible.
type Violation struct {
	Service string
	Key     string
	Message string
	Line    int
	// Hard: a finding compose_validation.mode: review can't waive — a limit that protects Mooring's own
	// memory and CPU (the fill and work limits), not a policy finding.
	Hard bool
}

func (v Violation) String() string {
	loc := ""
	if v.Line > 0 {
		loc = fmt.Sprintf(" (line %d)", v.Line)
	}
	if v.Service != "" {
		return fmt.Sprintf("service %q: %s%s", v.Service, v.Message, loc)
	}
	return v.Message + loc
}

// Result is the validation outcome.
type Result struct {
	Violations []Violation
}

// OK reports whether the compose document is safe to hand to docker compose.
func (r Result) OK() bool { return len(r.Violations) == 0 }

// Refused reports whether r stops the compose call: any finding outside review mode; in review mode
// (compose_validation.mode: review) only a Hard one.
func (r Result) Refused(review bool) bool {
	if !review {
		return !r.OK()
	}
	for _, v := range r.Violations {
		if v.Hard {
			return true
		}
	}
	return false
}

// Refusing is the findings that stop the compose call (Refused): every one outside review mode, only the Hard
// ones in review mode. A refusal lists these, never a finding review mode waives.
func (r Result) Refusing(review bool) []Violation {
	if !review {
		return r.Violations
	}
	var out []Violation
	for _, v := range r.Violations {
		if v.Hard {
			out = append(out, v)
		}
	}
	return out
}

// Error renders all violations as one message.
func (r Result) Error() string {
	if r.OK() {
		return ""
	}
	parts := make([]string, len(r.Violations))
	for i, v := range r.Violations {
		parts[i] = v.String()
	}
	return "compose rejected:\n  - " + strings.Join(parts, "\n  - ")
}

// The allowlists are the shape Mooring's generator writes (provision.composeFile), and nothing
// else: a compose file reaches docker compose only in the form Mooring itself would have written.
// A key the generator gains must be added here too (provision's TestGeneratedServiceKeys lists
// them; the golden fixtures set each one).

// allowedTopLevel: name, services and volumes are what the generator writes. x- extension keys are
// skipped (they are inert, and anchors are expanded first). Intentional: version is allowed although
// the generator never writes it — docker compose ignores the key, so it can change nothing.
var allowedTopLevel = map[string]bool{"version": true, "name": true, "services": true, "volumes": true}

// refusedTopLevel explains the top-level keys that are most often reached for.
var refusedTopLevel = map[string]string{
	"networks": "top-level networks are not allowed: each app gets its own default network, and a declared network can be one that already exists, such as the host's",
	"configs":  "top-level configs are not allowed: use config_files in mooring.yaml",
	"secrets":  "top-level secrets are not allowed: use secret_files in mooring.yaml",
}

// allowedServiceKeys are exactly the service keys the generator can write.
var allowedServiceKeys = map[string]bool{
	"image": true, "build": true, "restart": true, "ports": true, "volumes": true,
	"environment": true, "command": true, "healthcheck": true, "depends_on": true,
	"mem_limit": true, "mem_reservation": true, "stop_grace_period": true, "ulimits": true,
	"cpus": true, "scale": true, "shm_size": true, "profiles": true, "cap_drop": true,
}

// dangerousKeys map a known-dangerous key to a specific reason (better UX than
// the generic "unknown key" for the constructs operators most often reach for).
var dangerousKeys = map[string]string{
	"privileged":          "privileged containers are forbidden",
	"cap_add":             "cap_add is forbidden (escalates container capabilities)",
	"devices":             "devices are forbidden (host device access)",
	"device_cgroup_rules": "device_cgroup_rules are forbidden",
	"cgroup_parent":       "cgroup_parent is forbidden",
	"cgroup":              "cgroup is forbidden",
	"sysctls":             "sysctls are forbidden",
	"security_opt":        "security_opt is forbidden (can disable confinement)",
	"network_mode":        "network_mode is forbidden (host/container modes are unsafe)",
	"pid":                 "pid namespace sharing is forbidden",
	"ipc":                 "ipc namespace sharing is forbidden",
	"uts":                 "uts namespace sharing is forbidden",
	"userns_mode":         "userns_mode is forbidden",
	"runtime":             "runtime override is forbidden",
	"group_add":           "group_add is forbidden",
	"volumes_from":        "volumes_from is forbidden (use named volumes)",
	"external_links":      "external_links are forbidden",
	"extends":             "extends is not supported; inline the service",
	"tmpfs":               "service-level tmpfs is forbidden",
	"pid_mode":            "pid_mode is forbidden",
	"privileged_mode":     "privileged_mode is forbidden",
	"deploy":              "deploy is not allowed (it can reserve host devices); use replicas, cpus and mem_limit in mooring.yaml",
	"container_name":      "container_name is not allowed: a fixed name can take the name of another app's container",
	"labels":              "labels are not allowed: Mooring writes none, and docker compose's own labels are how Mooring finds an app's files",
	"logging":             "logging is not allowed: a logging driver can send the app's output off the host",
	"oom_score_adj":       "oom_score_adj is not allowed: it can make the kernel stop other processes before this container",
	"user":                "user is not allowed: a built image runs as its own user",
	"extra_hosts":         "extra_hosts is not allowed",
	"networks":            "a service networks key is not allowed: each app runs on its own default network",
	"env_file":            "env_file is not allowed: Mooring passes the app's env itself",
	"secrets":             "a service secrets key is not allowed: use secret_files in mooring.yaml",
	"configs":             "a service configs key is not allowed: use config_files in mooring.yaml",
}

// sensitivePaths can never be a bind source, even relative to run_dir.
var sensitivePaths = []string{
	"/", "/etc", "/proc", "/sys", "/dev", "/boot", "/root",
	"/var/run/docker.sock", "/run/docker.sock", "/var/lib/docker", "/var/run",
}

// Mooring's own files in an app's run dir. The run dir itself, these names, and everything under
// .mooring (generated Dockerfiles, rendered config, secret and certificate files, the digests) may
// not be a bind source: a container that can write to one could change what Mooring runs or mounts
// next, after the file was checked. Mooring's own read-only file mounts are the one exception.
const (
	stateDir    = ".mooring"
	composeName = "docker-compose.yml"
	ignoreName  = ".dockerignore"
)

// maxPathBytes / maxPathPart cap every path the validator judges, as written (Linux's PATH_MAX and
// NAME_MAX): the check is then bounded by a fixed amount of work, whatever the document holds.
const (
	maxPathBytes = 4096
	maxPathPart  = 255
)

// mooringPorts are the ports Mooring's own listeners use by default: 80 and 443 (the edge), 9000
// (the dashboard), 9001 (the dashboard's edge listener), 2019 (Caddy's admin API when it is on
// TCP) and 2375 (the Docker socket proxy). No app may publish one; Options.ReservedPorts adds the
// ones a host configured elsewhere. Intentional: each is refused even on a host where that listener
// is off or moved (the validator does not read config.yaml); a published copy of one could take
// loopback traffic meant for Mooring.
var mooringPorts = []int{80, 443, 2019, 2375, 9000, 9001}

// Options carry extra, deployment-specific inputs to the validator.
type Options struct {
	// ProtectedPaths are additional absolute host paths that must never be a bind
	// source (e.g. Mooring's data dir and config dir, holding the DB + master
	// key). Joined with the built-in sensitivePaths set (review #17).
	ProtectedPaths []string
	// ReservedPorts are host ports no app may publish in addition to mooringPorts: the ports of
	// Mooring's listeners when config.yaml moves them off their defaults.
	ReservedPorts    []int
	ReservedPortKeys map[int]string // the config.yaml key each ReservedPorts entry comes from, named in the finding
}

// ValidateBytes runs the full validation on a compose document. env is used for ${VAR}
// resolution (built from the app's .env, never Mooring's env); runDir is the app's run directory
// that bind mounts must stay under.
//
// raw is the document docker compose will be given: the template, with its ${VAR} references
// unresolved. It is parsed first and each value is then interpolated on its own, as compose does,
// so an env value is only ever the content of the scalar that names it. The time taken is bounded
// by the size of raw and maxExpandedNodes, never by what an env value holds.
func ValidateBytes(raw []byte, env Env, runDir string, opts Options) Result {
	var res Result
	add := func(v Violation) { res.Violations = append(res.Violations, v) }

	// Parse the document as written, THEN resolve ${VAR} per value scalar (what docker compose
	// does with the file and the env it is given): see parseTemplate.
	tpl, bad := parseTemplate(raw, env)
	if bad != nil {
		res.Violations = append(res.Violations, bad...)
		return res
	}
	root := tpl.root
	if root.Kind != yaml.MappingNode {
		add(Violation{Message: "compose root must be a mapping"})
		return res
	}
	// Fail closed on merge keys: a `<<` would hand a mapping its keys from somewhere the checks
	// below do not look.
	for _, line := range tpl.mergeLines {
		add(Violation{Key: "<<", Message: "YAML merge keys (<<) are not allowed; write the keys out", Line: line})
	}

	conf := newConfiner(runDir, opts.ProtectedPaths, opts.ReservedPorts, tpl.vars)
	conf.portKeys = opts.ReservedPortKeys

	var servicesNode, configsNode, secretsNode, volumesNode *yaml.Node
	for _, kv := range pairs(root) {
		key := kv.key.Value
		if strings.HasPrefix(key, "x-") {
			continue // extension fields are allowed and ignored
		}
		if reason, ok := refusedTopLevel[key]; ok {
			add(Violation{Key: key, Message: reason, Line: kv.key.Line})
		} else if !allowedTopLevel[key] {
			add(Violation{Key: key, Message: "unknown top-level key " + quote(key), Line: kv.key.Line})
			continue
		}
		switch key {
		case "services":
			servicesNode = kv.val
		case "configs":
			configsNode = kv.val
		case "secrets":
			secretsNode = kv.val
		case "volumes":
			volumesNode = kv.val
		}
	}

	// Top-level configs/secrets `file:` and named-volume host binds are real bind surfaces too
	// (critical review #2). Refused as keys above; their paths are still judged, so the findings
	// say everything that is wrong with them.
	for _, v := range checkTopLevelFileRefs(configsNode, "configs", conf) {
		add(v)
	}
	for _, v := range checkTopLevelFileRefs(secretsNode, "secrets", conf) {
		add(v)
	}
	for _, v := range checkTopLevelVolumes(volumesNode, conf) {
		add(v)
	}

	if servicesNode == nil {
		add(Violation{Message: "no services defined"})
		return res
	}
	if servicesNode.Kind != yaml.MappingNode {
		add(Violation{Message: "services must be a mapping"})
		return res
	}

	var binds []bindRef
	for _, svc := range pairs(servicesNode) {
		name := svc.key.Value
		if svc.val.Kind != yaml.MappingNode {
			add(Violation{Service: name, Message: "service must be a mapping", Line: svc.val.Line})
			continue
		}
		for _, field := range pairs(svc.val) {
			k := field.key.Value
			if strings.HasPrefix(k, "x-") {
				continue
			}
			if reason, bad := dangerousKeys[k]; bad {
				add(Violation{Service: name, Key: k, Message: reason, Line: field.key.Line})
			} else if !allowedServiceKeys[k] {
				add(Violation{Service: name, Key: k, Message: "key " + quote(k) + " is not allowed: Mooring generates the compose file and never writes it", Line: field.key.Line})
				continue
			}
			// The keys below are judged even when refused above, so every finding is reported.
			switch k {
			case "volumes":
				for _, v := range checkVolumes(name, field.val, conf, &binds) {
					add(v)
				}
			case "env_file":
				for _, v := range checkEnvFiles(name, field.val, conf) {
					add(v)
				}
			case "ports":
				for _, v := range checkPorts(name, field.val, conf) {
					add(v)
				}
			case "build":
				for _, v := range checkBuild(name, field.val, conf) {
					add(v)
				}
			case "labels":
				for _, v := range checkLabels(name, field.val) {
					add(v)
				}
			case "ulimits":
				for _, v := range checkUlimits(name, field.val) {
					add(v)
				}
			case "cap_drop":
				if v, bad := checkCapDrop(name, field.val, conf); bad {
					add(v)
				}
			}
		}
	}
	for _, v := range nestedBinds(binds) {
		add(v)
	}
	return res
}

// checkBuild allows a build in exactly the form Mooring writes: context "." (the app's checkout)
// and the Dockerfile Mooring generated for this service. A Dockerfile from the repository could
// hold any instruction; every other build option (additional_contexts, network, entitlements, ssh,
// secrets, cache_to/cache_from, dockerfile_inline, extra_hosts, args, ...) widens what a build can
// reach. The context and Dockerfile are still confined like bind mounts, and a variable in either
// is refused.
func checkBuild(svc string, node *yaml.Node, c confiner) []Violation {
	var vs []Violation
	bad := func(line int, msg string) {
		vs = append(vs, Violation{Service: svc, Key: "build", Message: msg, Line: line})
	}
	wantDockerfile := stateDir + "/Dockerfile." + svc
	form := "build must be the form Mooring writes: context \".\" and dockerfile " + quote(wantDockerfile)
	switch node.Kind {
	case yaml.ScalarNode: // short form: build: <context>
		if msg := c.checkPath(node, node.Value, "build context", ""); msg != "" {
			bad(node.Line, msg)
		}
		bad(node.Line, form)
		return vs
	case yaml.MappingNode:
	default:
		bad(node.Line, form)
		return vs
	}
	context, dockerfile := ".", ""
	var ctxNode, dfNode *yaml.Node
	for _, f := range pairs(node) {
		switch f.key.Value {
		case "context":
			if f.val.Value != "" {
				context = f.val.Value
			}
			ctxNode = f.val
		case "dockerfile":
			dockerfile, dfNode = f.val.Value, f.val
		default:
			bad(f.key.Line, "build option "+quote(f.key.Value)+" is not allowed: Mooring writes only context and dockerfile")
		}
	}
	ctxVar, dfVar := false, false
	if msg := c.checkPath(ctxNode, context, "build context", ""); msg != "" {
		ctxVar = c.vars[ctxNode] != ""
		bad(lineOr(ctxNode, node), msg)
	}
	if dockerfile != "" || c.vars[dfNode] != "" {
		// The Dockerfile path is relative to the context; confine context/dockerfile.
		j := c.judge(filepath.Join(context, dockerfile))
		if v := c.variable(dfNode, "build dockerfile", j.verdict); v != "" {
			dfVar = true
			bad(dfNode.Line, v)
		} else if j.msg != "" {
			bad(dfNode.Line, "build dockerfile "+quote(dockerfile)+": "+j.msg)
		}
	}
	if !ctxVar && (ctxNode == nil || ctxNode.Kind != yaml.ScalarNode || ctxNode.Value != ".") {
		bad(lineOr(ctxNode, node), "build context must be \".\", the app directory, as Mooring writes it")
	}
	if !dfVar && (dfNode == nil || dfNode.Kind != yaml.ScalarNode || dfNode.Value != wantDockerfile) {
		bad(lineOr(dfNode, node), "build dockerfile must be "+quote(wantDockerfile)+", the Dockerfile Mooring generates for this service")
	}
	return vs
}

func lineOr(n, parent *yaml.Node) int {
	if n != nil {
		return n.Line
	}
	return parent.Line
}

// checkLabels refuses a label in docker compose's own namespace whatever else is decided about
// labels: com.docker.compose.* labels tell Mooring which project, directory and files a container
// belongs to, and no app may set them.
func checkLabels(svc string, node *yaml.Node) []Violation {
	var vs []Violation
	reserved := func(k string, line int) {
		if strings.HasPrefix(strings.TrimSpace(k), "com.docker.compose") {
			vs = append(vs, Violation{Service: svc, Key: "labels", Line: line,
				Message: "label " + quote(cut(k, 80)) + " is reserved: com.docker.compose labels are set by docker compose and Mooring relies on them"})
		}
	}
	switch node.Kind {
	case yaml.MappingNode:
		for _, kv := range pairs(node) {
			reserved(kv.key.Value, kv.key.Line)
		}
	case yaml.SequenceNode:
		for _, e := range node.Content {
			k, _, _ := strings.Cut(e.Value, "=")
			reserved(k, e.Line)
		}
	}
	return vs
}

// checkCapDrop allows cap_drop in exactly the form Mooring writes: the single entry NET_RAW, written
// out (not a variable). Dropping more would be harmless, but the validator accepts only what the
// generator can produce.
func checkCapDrop(svc string, node *yaml.Node, c confiner) (Violation, bool) {
	if node.Kind == yaml.SequenceNode && len(node.Content) == 1 {
		e := node.Content[0]
		if e.Kind == yaml.ScalarNode && e.Value == "NET_RAW" && c.vars[e] == "" {
			return Violation{}, false
		}
	}
	return Violation{Service: svc, Key: "cap_drop", Line: node.Line,
		Message: "cap_drop must be [NET_RAW], the form Mooring writes (net_raw: true in mooring.yaml keeps NET_RAW)"}, true
}

// checkUlimits allows nofile only, the one limit Mooring writes.
func checkUlimits(svc string, node *yaml.Node) []Violation {
	if node.Kind != yaml.MappingNode {
		return []Violation{{Service: svc, Key: "ulimits", Message: "ulimits must be a mapping", Line: node.Line}}
	}
	var vs []Violation
	for _, kv := range pairs(node) {
		if kv.key.Value != "nofile" {
			vs = append(vs, Violation{Service: svc, Key: "ulimits", Line: kv.key.Line,
				Message: "ulimit " + quote(cut(kv.key.Value, 64)) + " is not allowed: Mooring sets only nofile"})
		}
	}
	return vs
}

type kvPair struct{ key, val *yaml.Node }

// pairs returns the key/value node pairs of a mapping node.
func pairs(m *yaml.Node) []kvPair {
	var out []kvPair
	for i := 0; i+1 < len(m.Content); i += 2 {
		out = append(out, kvPair{key: m.Content[i], val: m.Content[i+1]})
	}
	return out
}

// confiner decides whether a bind source is safe: confined under run_dir and
// clear of sensitive + Mooring-owned paths, evaluated on the symlink-resolved
// path (best-effort) so an existing symlink can't escape (review #5/#10). NOTE:
// a symlink created BETWEEN validation and `docker compose` (TOCTOU, review #14)
// is not closed here; the rules on Mooring's own files and on nested bind sources
// take away the container mounts that could plant one.
type confiner struct {
	runDir     string
	realRunDir string // runDir with its existing symlinks resolved
	protected  []string
	ports      []int          // host ports no service may publish
	portKeys   map[int]string // the config.yaml key a port comes from (Options.ReservedPortKeys)
	// vars holds the value scalars that were written with a variable (template.vars).
	vars map[*yaml.Node]string
	// cache holds the judgement of each source string already judged in this validation (an
	// anchor used many times names the same source many times).
	cache map[string]judgement
	eval  func(string) string
}

func newConfiner(runDir string, protected []string, ports []int, vars map[*yaml.Node]string) confiner {
	rd := filepath.Clean(runDir)
	c := confiner{runDir: rd, protected: protected, vars: vars, cache: map[string]judgement{}, eval: evalExisting}
	c.ports = append(append(c.ports, mooringPorts...), ports...)
	c.realRunDir = c.eval(rd)
	return c
}

// bindVerdict is what bind decided about a source, without the text of the message.
type bindVerdict int

const (
	bindOK bindVerdict = iota
	bindHome
	bindForbidden
	bindEscapes
	bindTooLong
)

// judgement is what judge decided about one source.
type judgement struct {
	verdict bindVerdict
	msg     string
	abs     string // the source made absolute and cleaned, as docker compose resolves it
	real    string // abs with the symlinks that exist now resolved
}

// variable refuses a judged path that was written with a variable, and returns "" for one that was
// not. Mooring would be judging its own reading of the value, and docker compose fills it in
// itself: from its own .env reader when the app has no stored env, and with its own ${...} grammar
// (nested defaults, inline comments), so the two readings can differ and the path that is mounted
// would not be the path that was judged. A `$` meant literally is a variable to docker compose too
// (`./data$x` mounts ./data), so the advice is to rename the path, as the definition layer says.
// what names the field ("volume source"). The message quotes the text as written and never the
// value (an env value can be a secret); it does say when the value at hand is itself a path Mooring
// refuses.
func (c confiner) variable(n *yaml.Node, what string, verdict bindVerdict) string {
	return c.dollar(n, what, verdict, "rename the path")
}

// portVariable is variable for a port value.
func (c confiner) portVariable(n *yaml.Node, what string) string {
	return c.dollar(n, what, bindOK, "write the port number out")
}

func (c confiner) dollar(n *yaml.Node, what string, verdict bindVerdict, advice string) string {
	if n == nil {
		return ""
	}
	written, ok := c.vars[n]
	if !ok {
		return ""
	}
	msg := what + " " + quote(cut(written, 200)) + " contains $, which docker compose reads as a variable"
	switch verdict {
	case bindForbidden:
		msg += " (with the current env it resolves to a forbidden host path)"
	case bindEscapes:
		msg += " (with the current env it escapes the app directory)"
	case bindHome:
		msg += " (with the current env it uses a home (~) path)"
	}
	return msg + ": " + advice
}

// checkPath judges one path-valued scalar: a variable in it is refused outright (see variable),
// otherwise it is confined like any bind source. prefix goes in front of the confinement message.
func (c confiner) checkPath(n *yaml.Node, value, what, prefix string) string {
	j := c.judge(value)
	if v := c.variable(n, what, j.verdict); v != "" {
		return v
	}
	if j.msg == "" {
		return ""
	}
	return prefix + j.msg
}

func (c confiner) bind(src string) string { return c.judge(src).msg }

// judge confines one source (cached per source string for the length of one validation).
func (c confiner) judge(src string) judgement {
	if j, ok := c.cache[src]; ok {
		return j
	}
	j := c.judgeUncached(src)
	c.cache[src] = j
	return j
}

func (c confiner) judgeUncached(src string) judgement {
	if pathTooLong(src) {
		// Refused before any file system work; the path itself is not repeated.
		return judgement{verdict: bindTooLong, msg: fmt.Sprintf("a path of %d bytes is too long (at most %d bytes, and %d per part between slashes)", len(src), maxPathBytes, maxPathPart)}
	}
	if strings.HasPrefix(src, "~") {
		return judgement{verdict: bindHome, msg: "bind source " + quote(src) + " uses a home (~) path; binds must stay under the app directory"}
	}
	resolved := src
	if !filepath.IsAbs(src) {
		resolved = filepath.Join(c.runDir, src)
	}
	resolved = filepath.Clean(resolved)
	real := c.eval(resolved)
	j := judgement{abs: resolved, real: real}

	// viaLink: the source as written is fine and the link it goes through is not; the message then
	// names where the link leads.
	forbidden := func(viaLink bool) judgement {
		how, shown := "resolves to", resolved
		if viaLink {
			how, shown = "leads through a link to", real
		}
		j.verdict, j.msg = bindForbidden, "bind source "+quote(src)+" "+how+" a forbidden host path "+quote(shown)
		return j
	}
	isForbidden := func(p string) bool {
		if p == "/" || strings.HasSuffix(p, "/docker.sock") {
			return true
		}
		for _, sp := range sensitivePaths {
			if sp = filepath.Clean(sp); sp != "/" && pathConflicts(p, sp) {
				return true
			}
		}
		for _, sp := range c.protected {
			if sp = filepath.Clean(sp); sp != "" && sp != "/" && sp != "." && pathConflicts(p, sp) {
				return true
			}
		}
		return false
	}
	if isForbidden(resolved) {
		return forbidden(false)
	}
	if isForbidden(real) {
		return forbidden(true)
	}
	rel, err := filepath.Rel(c.realRunDir, real)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		j.verdict, j.msg = bindEscapes, "bind source "+quote(src)+" escapes the app directory (resolved "+quote(real)+")"
		return j
	}
	return j
}

// mooringFiles returns why a confined bind source must not be mounted because it is the run dir,
// is or lies under .mooring, or is a file Mooring writes there, or "" when it is none of these.
// Mooring's own file mounts pass: read-only, at .mooring/{cfg,secrets,certs}/<this service>/<one
// entry>, with no symlink on the way (src as resolved equals src as written).
func (c confiner) mooringFiles(j judgement, src, svc string, readOnly bool) string {
	relAbs, inAbs := relUnder(j.abs, c.runDir)
	relReal, inReal := relUnder(j.real, c.realRunDir)
	if readOnly && inAbs && inReal && relAbs == relReal && ownMount(relAbs, svc) {
		return ""
	}
	for _, rel := range [2]string{relAbs, relReal} {
		switch {
		case rel == ".":
			return "bind source " + quote(src) + " is the app directory itself: it holds the files Mooring writes for the app, and a container that can write there could change them; mount a subdirectory such as ./data"
		case rel == stateDir || strings.HasPrefix(rel, stateDir+"/"):
			return "bind source " + quote(src) + " is inside .mooring, the folder where Mooring keeps this app's generated Dockerfiles, config, secret and certificate files; mount a different directory"
		case rel == composeName:
			return "bind source " + quote(src) + " is named docker-compose.yml, like the compose file Mooring generates; mount a different file"
		case rel == ignoreName:
			return "bind source " + quote(src) + " is the .dockerignore Mooring writes to keep .mooring out of builds; mount a different file"
		}
	}
	return ""
}

// relUnder returns p relative to base ("." for base itself) when p is base or under it. Both are
// clean absolute paths.
func relUnder(p, base string) (string, bool) {
	if p == base {
		return ".", true
	}
	if base == "/" {
		return strings.TrimPrefix(p, "/"), p != ""
	}
	if strings.HasPrefix(p, base+"/") {
		return p[len(base)+1:], true
	}
	return "", false
}

// ownMount reports whether rel is one of svc's own file mounts: a config file, a secret file or a
// certificate directory Mooring renders for that service.
func ownMount(rel, svc string) bool {
	parts := strings.Split(rel, "/")
	if len(parts) != 4 || parts[0] != stateDir || parts[2] != svc || parts[3] == "" {
		return false
	}
	switch parts[1] {
	case "cfg", "secrets", "certs":
		return true
	}
	return false
}

// bindRef is one confined bind source, kept to check that no two are inside each other.
type bindRef struct {
	svc, src  string
	abs, real string
	line      int
}

// nestedBinds refuses a bind source that lies inside another bind source of the same app (any
// service). A container that can write to the outer directory can replace part of the inner path
// with a symlink between Mooring's check and docker's mount, and Docker follows a symlinked bind
// source.
//
// Intentional: equal sources pass. Two services sharing one directory (uploads between a web and a
// worker service) is common, and no container can replace the directory another one mounts: none
// of them has its parent.
func nestedBinds(binds []bindRef) []Violation {
	var vs []Violation
	reported := map[[2]int]bool{}
	for _, which := range [2]func(b bindRef) string{
		func(b bindRef) string { return b.abs },
		func(b bindRef) string { return b.real },
	} {
		for _, pair := range nestedPairs(len(binds), func(i int) string { return which(binds[i]) }) {
			if reported[pair] {
				continue
			}
			reported[pair] = true
			in, out := binds[pair[0]], binds[pair[1]]
			vs = append(vs, Violation{Service: in.svc, Key: "volumes", Line: in.line,
				Message: "bind source " + quote(in.src) + " is inside bind source " + quote(out.src) + " of service " + quote(out.svc) +
					": a container that can write to the outer one could swap part of the inner path for a link before docker mounts it; use directories that are not inside each other"})
		}
	}
	return vs
}

// nestedPairs returns, for each path that lies strictly inside another, the pair (inner, nearest
// outer) by index. Paths are clean and slash-separated. Sorting with "/" read as the lowest byte
// puts every path right before the paths inside it, so one pass with a stack of open ancestors
// finds them all in O(n log n).
func nestedPairs(n int, path func(int) string) [][2]int {
	idx := make([]int, n)
	keys := make([]string, n)
	for i := range idx {
		idx[i] = i
		keys[i] = strings.ReplaceAll(path(i), "/", "\x00")
	}
	sort.SliceStable(idx, func(a, b int) bool { return keys[idx[a]] < keys[idx[b]] })
	var out [][2]int
	var stack []int // indexes of the open ancestors, outermost first
	for _, i := range idx {
		p := path(i)
		for len(stack) > 0 {
			top := path(stack[len(stack)-1])
			if p == top || strings.HasPrefix(p, top+"/") || top == "/" {
				break
			}
			stack = stack[:len(stack)-1]
		}
		if len(stack) > 0 {
			top := stack[len(stack)-1]
			if path(top) == p {
				continue // the same path again: not nested
			}
			out = append(out, [2]int{i, top})
		}
		stack = append(stack, i)
	}
	return out
}

// checkVolumes confines every bind mount under runDir (plan §5.6 step 4).
func checkVolumes(svc string, node *yaml.Node, c confiner, binds *[]bindRef) []Violation {
	var vs []Violation
	if node.Kind != yaml.SequenceNode {
		return []Violation{{Service: svc, Key: "volumes", Message: "volumes must be a list", Line: node.Line}}
	}
	bad := func(line int, msg string) {
		vs = append(vs, Violation{Service: svc, Key: "volumes", Message: msg, Line: line})
	}
	for _, entry := range node.Content {
		var src, target string
		var srcNode *yaml.Node
		isBind, readOnly := false, false
		switch entry.Kind {
		case yaml.ScalarNode: // short form "source:target[:mode]"
			sv, perr := parseShortVolume(entry.Value)
			isBind = perr == "" && isBindSource(sv.source)
			verdict := bindOK
			if isBind {
				verdict = c.judge(sv.source).verdict
			}
			// The whole entry is one value: a variable anywhere in it can move the field
			// separators, so it is refused wherever it stands.
			if v := c.variable(entry, "volume entry", verdict); v != "" {
				bad(entry.Line, v)
				continue
			}
			if perr != "" {
				bad(entry.Line, "volume entry "+quote(cut(entry.Value, 200))+": "+perr)
				continue
			}
			src, target, readOnly, srcNode = sv.source, sv.target, sv.mode == "ro", entry
		case yaml.MappingNode: // long form {type, source, target, read_only}
			typ := ""
			for _, f := range pairs(entry) {
				switch f.key.Value {
				case "type":
					typ = f.val.Value
				case "source":
					src, srcNode = f.val.Value, f.val
				case "target":
					target = f.val.Value
				case "read_only":
					readOnly = f.val.Value == "true"
				default:
					bad(f.key.Line, "volume option "+quote(cut(f.key.Value, 64))+" is not allowed: Mooring writes only type, source, target and read_only")
				}
			}
			// Type-agnostic: a source that looks like a host path is confined whatever the declared
			// type (never trust an attacker hint for a security decision, review #3), and a bind is
			// a host path whatever its source looks like: docker compose resolves `source: foo`
			// against the project directory.
			isBind = typ == "bind" || isBindSource(src)
			verdict := bindOK
			if isBind {
				verdict = c.judge(src).verdict
			}
			if v := c.variable(srcNode, "volume source", verdict); v != "" {
				bad(entry.Line, v)
				continue
			}
			if typ != "bind" && typ != "volume" {
				bad(entry.Line, "volume type "+quote(cut(typ, 64))+" is not allowed: use bind or volume")
			}
		default: // fail closed on any unrecognized node kind (review #7)
			bad(entry.Line, "unsupported volume entry")
			continue
		}
		if pathTooLong(target) {
			bad(entry.Line, fmt.Sprintf("a volume target of %d bytes is too long (at most %d bytes, and %d per part between slashes)", len(target), maxPathBytes, maxPathPart))
		}
		if !isBind {
			continue
		}
		j := c.judge(src)
		if j.msg != "" {
			bad(entry.Line, j.msg)
			continue
		}
		if msg := c.mooringFiles(j, src, svc, readOnly); msg != "" {
			bad(entry.Line, msg)
			continue
		}
		if c.vars[srcNode] == "" {
			*binds = append(*binds, bindRef{svc: svc, src: src, abs: j.abs, real: j.real, line: entry.Line})
		}
	}
	return vs
}

// shortVolume is a short-form volume entry split as docker compose splits it.
type shortVolume struct{ source, target, mode string }

// parseShortVolume splits "source:target[:mode]" (or a bare "target": an anonymous volume). It
// refuses what docker compose reads differently from a plain split: a one-letter name before ':'
// is a Windows drive letter to compose (`v:/x` is an anonymous volume with target "v:/x"); and it
// allows only the modes Mooring writes.
func parseShortVolume(s string) (shortVolume, string) {
	if s == "" {
		return shortVolume{}, "the entry is empty"
	}
	if r, size := utf8.DecodeRuneInString(s); unicode.IsLetter(r) && size < len(s) && s[size] == ':' {
		return shortVolume{}, "a one-letter name before ':' is read by docker compose as a Windows drive letter; use a name of two or more characters"
	}
	f := strings.Split(s, ":")
	var v shortVolume
	switch len(f) {
	case 1:
		return shortVolume{target: f[0]}, ""
	case 2:
		v = shortVolume{source: f[0], target: f[1]}
	case 3:
		v = shortVolume{source: f[0], target: f[1], mode: f[2]}
	default:
		return shortVolume{}, "too many ':' (the form is source:target or source:target:ro)"
	}
	if v.source == "" || v.target == "" {
		return shortVolume{}, "the source and the target must not be empty"
	}
	if len(f) == 3 && v.mode != "ro" && v.mode != "rw" {
		return shortVolume{}, "mode " + quote(cut(v.mode, 64)) + " is not allowed: use ro or rw"
	}
	return v, ""
}

func checkEnvFiles(svc string, node *yaml.Node, c confiner) []Violation {
	var vs []Violation
	check := func(n *yaml.Node, line int) {
		if msg := c.checkPath(n, n.Value, "env_file path", "env_file "); msg != "" {
			vs = append(vs, Violation{Service: svc, Key: "env_file", Message: msg, Line: line})
		}
	}
	switch node.Kind {
	case yaml.ScalarNode:
		check(node, node.Line)
	case yaml.SequenceNode:
		for _, e := range node.Content {
			switch e.Kind {
			case yaml.ScalarNode:
				check(e, e.Line)
			case yaml.MappingNode:
				for _, f := range pairs(e) {
					if f.key.Value == "path" {
						check(f.val, e.Line)
					}
				}
			default:
				vs = append(vs, Violation{Service: svc, Key: "env_file", Message: "unsupported env_file entry", Line: e.Line})
			}
		}
	}
	return vs
}

// checkTopLevelFileRefs scans top-level configs:/secrets: `file:` refs, which are
// real host-file bind surfaces mounted into services (critical review #2).
func checkTopLevelFileRefs(node *yaml.Node, kind string, c confiner) []Violation {
	var vs []Violation
	if node == nil || node.Kind != yaml.MappingNode {
		return vs
	}
	for _, entry := range pairs(node) {
		name := entry.key.Value
		if entry.val.Kind != yaml.MappingNode {
			continue
		}
		for _, f := range pairs(entry.val) {
			if f.key.Value == "file" && f.val.Kind == yaml.ScalarNode {
				if msg := c.checkPath(f.val, f.val.Value, kind+" file path", kind+" "+quote(name)+" "); msg != "" {
					vs = append(vs, Violation{Key: kind, Message: msg, Line: f.val.Line})
				}
			}
		}
	}
	return vs
}

// checkTopLevelVolumes allows the named volumes the generator writes (`name:` with no value) and
// nothing more. external or name can point a volume at another app's; driver and driver_opts can
// make one a host bind ({type: none, o: bind, device: /}), so a device is also judged as a bind
// source (critical review #2).
func checkTopLevelVolumes(node *yaml.Node, c confiner) []Violation {
	var vs []Violation
	if node == nil {
		return vs
	}
	if node.Kind != yaml.MappingNode {
		return append(vs, Violation{Key: "volumes", Message: "top-level volumes must be a mapping of volume names", Line: node.Line})
	}
	for _, entry := range pairs(node) {
		name := entry.key.Value
		val := entry.val
		plain := (val.Kind == yaml.ScalarNode && val.Tag == "!!null") || (val.Kind == yaml.MappingNode && len(val.Content) == 0)
		if !plain {
			vs = append(vs, Violation{Key: "volumes", Line: val.Line,
				Message: "volume " + quote(cut(name, 64)) + ": only a plain named volume is allowed (no driver, driver_opts, external, name or labels)"})
		}
		if val.Kind != yaml.MappingNode {
			continue
		}
		for _, f := range pairs(val) {
			if f.key.Value == "driver_opts" && f.val.Kind == yaml.MappingNode {
				var device string
				var devNode *yaml.Node
				for _, o := range pairs(f.val) {
					if o.key.Value == "device" {
						device, devNode = o.val.Value, o.val
					}
				}
				verdict := bindOK
				if isBindSource(device) {
					verdict = c.judge(device).verdict
				}
				if v := c.variable(devNode, "volume device", verdict); v != "" {
					vs = append(vs, Violation{Key: "volumes", Message: "volume " + quote(name) + ": " + v, Line: f.val.Line})
					continue
				}
				if device != "" && isBindSource(device) {
					if msg := c.bind(device); msg != "" {
						vs = append(vs, Violation{Key: "volumes", Message: "volume " + quote(name) + " device " + msg, Line: f.val.Line})
					}
				}
			}
		}
	}
	return vs
}

// isBindSource reports whether a volume source is a host path (bind), as opposed to a named
// volume. docker compose reads a source starting with '.', '/', '~' or '\' as a path; a source
// with a slash anywhere is judged as one too (stricter than compose, which refuses it as an
// unknown volume).
func isBindSource(src string) bool {
	if src == "" {
		return false
	}
	return strings.HasPrefix(src, "/") || strings.HasPrefix(src, ".") ||
		strings.HasPrefix(src, "~") || strings.HasPrefix(src, `\`) || strings.Contains(src, "/")
}

// maxLinks bounds the symlinks evalExisting follows (the kernel's own limit is 40).
const maxLinks = 255

// evalExisting resolves the symlinks on the longest existing prefix of p and joins the rest of p
// on unresolved, so an existing symlink in the path is followed even when the end of the path
// does not exist yet (review #5/#10). It walks p once from the root, resolving each link where it
// meets it (at most maxLinks), and stops at the first missing component, so the work grows with
// the length of p, not its square. A link loop, or more than maxLinks links, ends the walk there
// and the rest is joined on as written.
func evalExisting(p string) string {
	p = filepath.Clean(p)
	if !filepath.IsAbs(p) {
		return p // the validator only passes absolute paths
	}
	var rest []string
	if p != "/" {
		rest = strings.Split(p[1:], "/")
	}
	cur, links := "/", 0
	for len(rest) > 0 {
		part := rest[0]
		rest = rest[1:]
		switch part {
		case "", ".":
			continue
		case "..":
			cur = filepath.Dir(cur)
			continue
		}
		next := filepath.Join(cur, part)
		fi, err := os.Lstat(next)
		if err != nil {
			return joinRest(next, rest)
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			cur = next
			continue
		}
		links++
		target, err := os.Readlink(next)
		if err != nil || links > maxLinks {
			return joinRest(next, rest)
		}
		if filepath.IsAbs(target) {
			cur = "/"
		}
		rest = append(strings.Split(target, "/"), rest...)
	}
	return cur
}

func joinRest(p string, rest []string) string {
	if len(rest) == 0 {
		return p
	}
	return filepath.Join(p, strings.Join(rest, "/"))
}

// pathTooLong reports whether p is longer than maxPathBytes or has a part between slashes longer
// than maxPathPart.
func pathTooLong(p string) bool {
	if len(p) > maxPathBytes {
		return true
	}
	start := 0
	for i := 0; i <= len(p); i++ {
		if i == len(p) || p[i] == '/' {
			if i-start > maxPathPart {
				return true
			}
			start = i + 1
		}
	}
	return false
}

// under reports whether x is within y (x == y or x is a descendant of y).
func under(x, y string) bool {
	if x == y {
		return true
	}
	return strings.HasPrefix(x, y+string(filepath.Separator))
}

// pathConflicts reports whether a and b are the same, or one contains the other.
func pathConflicts(a, b string) bool { return under(a, b) || under(b, a) }

func quote(s string) string { return "\"" + s + "\"" }

// cut shortens text taken from the document for a message.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

// checkPorts refuses a service that publishes a host port Mooring uses (80/443 for the edge, and
// the ports of Mooring's own listeners). It reads every form docker compose accepts: the short
// form ("c", "h:c", "ip:h:c", "[ipv6]:h:c", each port possibly a range, "/tcp" or "/udp" at the
// end) and the long form ({target, published, ...}). Anything it cannot read the host port of is
// refused (fail closed): docker compose refuses those itself, or reads them as something else.
func checkPorts(svc string, node *yaml.Node, c confiner) []Violation {
	var vs []Violation
	if node.Kind != yaml.SequenceNode {
		return []Violation{{Service: svc, Key: "ports", Message: "ports must be a list", Line: node.Line}}
	}
	bad := func(line int, msg string) {
		vs = append(vs, Violation{Service: svc, Key: "ports", Line: line, Message: msg})
	}
	judge := func(line int, lo, hi int) {
		for _, p := range c.ports {
			if p >= lo && p <= hi {
				bad(line, reservedPortMessage(p, c.portKeys[p]))
				return
			}
		}
	}
	for _, entry := range node.Content {
		switch entry.Kind {
		case yaml.ScalarNode:
			if v := c.portVariable(entry, "ports entry"); v != "" {
				bad(entry.Line, v)
				continue
			}
			lo, hi, msg := shortFormHostPorts(entry.Value)
			if msg != "" {
				bad(entry.Line, "ports entry "+quote(cut(entry.Value, 100))+": "+msg)
				continue
			}
			if lo > 0 {
				judge(entry.Line, lo, hi)
			}
		case yaml.MappingNode:
			for _, kv := range pairs(entry) {
				if kv.key.Value != "published" {
					continue
				}
				if v := c.portVariable(kv.val, "published port"); v != "" {
					bad(entry.Line, v)
					continue
				}
				if kv.val.Kind != yaml.ScalarNode {
					bad(entry.Line, "published must be a port number")
					continue
				}
				lo, hi, ok := portRange(kv.val.Value)
				if !ok {
					bad(entry.Line, "published "+quote(cut(kv.val.Value, 40))+" is not a plain port number (decimal digits, or a range such as 8000-8010)")
					continue
				}
				judge(entry.Line, lo, hi)
			}
		default:
			bad(entry.Line, "unsupported ports entry")
		}
	}
	return vs
}

// reservedPortMessage is the finding for host port p; key is the config.yaml key Mooring's listener
// on p comes from, or "".
func reservedPortMessage(p int, key string) string {
	switch {
	case p == 80 || p == 443:
		return fmt.Sprintf("publishing host port %d is not allowed: the managed edge owns ports 80 and 443; declare an internal port and add an edge route", p)
	case key != "":
		return fmt.Sprintf("publishing host port %d is not allowed: Mooring listens on it (%s in /etc/mooring/config.yaml); publish a different host port", p, key)
	}
	return fmt.Sprintf("publishing host port %d is not allowed: Mooring's own listeners use it (by default 9000 and 9001 for the dashboard, 2019 for Caddy's admin API, 2375 for the Docker socket proxy); publish a different host port", p)
}

// shortFormHostPorts returns the host port range a short-form ports entry publishes (0, 0 for an
// entry that publishes no fixed host port: a container port alone, or "ip::c"), or why it cannot
// be read. An IPv6 host address must be in brackets; a plain split must give one to three fields.
func shortFormHostPorts(s string) (lo, hi int, msg string) {
	if s == "" || strings.ContainsFunc(s, unicode.IsSpace) {
		return 0, 0, "is not a ports entry"
	}
	if i := strings.LastIndexByte(s, '/'); i >= 0 {
		if proto := s[i+1:]; proto != "tcp" && proto != "udp" {
			return 0, 0, "the protocol must be tcp or udp"
		}
		s = s[:i]
	}
	var fields []string
	if strings.HasPrefix(s, "[") {
		j := strings.IndexByte(s, ']')
		if j < 0 || !strings.HasPrefix(s[j+1:], ":") {
			return 0, 0, "an IPv6 host address must be written [address]:host:container"
		}
		fields = strings.Split(s[j+2:], ":")
		if len(fields) != 2 {
			return 0, 0, "an IPv6 host address must be written [address]:host:container"
		}
	} else {
		fields = strings.Split(s, ":")
		switch len(fields) {
		case 1:
			return 0, 0, "" // container port only
		case 2:
			fields = fields[0:2]
		case 3:
			fields = fields[1:3]
		default:
			return 0, 0, "too many ':' (write an IPv6 host address in brackets)"
		}
	}
	host := fields[0]
	if host == "" {
		return 0, 0, "" // "ip::container": docker picks a free host port
	}
	lo, hi, ok := portRange(host)
	if !ok {
		return 0, 0, "the host port must be a port number (decimal digits, or a range such as 8000-8010)"
	}
	return lo, hi, ""
}

// portRange reads "N" or "N-M" written in decimal digits only, each between 1 and 65535 with N ≤ M.
// docker compose and YAML read other spellings (0x50, 0o120, 0b1010000, 8_0, "+80") as numbers or
// as text, never the way a plain split would; they are refused.
func portRange(s string) (lo, hi int, ok bool) {
	a, b, isRange := strings.Cut(s, "-")
	lo, ok = decimalPort(a)
	if !ok {
		return 0, 0, false
	}
	hi = lo
	if isRange {
		if hi, ok = decimalPort(b); !ok || hi < lo {
			return 0, 0, false
		}
	}
	return lo, hi, true
}

func decimalPort(s string) (int, bool) {
	if s == "" || len(s) > 5 {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, false
	}
	return n, true
}

// SortViolations orders violations by line for stable display.
func (r *Result) SortViolations() {
	sort.SliceStable(r.Violations, func(i, j int) bool { return r.Violations[i].Line < r.Violations[j].Line })
}
