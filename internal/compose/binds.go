package compose

import (
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// BindMount is one host path a compose file mounts into a container: Source is absolute and clean (a
// relative source resolved against the project directory, as docker compose resolves it).
type BindMount struct {
	Service  string // "" for a top-level config, secret or volume device
	Source   string
	Target   string
	ReadOnly bool
}

// BindMounts returns every host-path mount data gives docker compose: each service's bind volumes (short
// and long form, with the validator's reading of what counts as a bind), the files of top-level configs and
// secrets (mounted read-only), and the device of a top-level volume (writable). Named volumes, anonymous
// volumes and tmpfs are not host paths. projectDir is the directory compose resolves relative sources
// against (--project-directory).
//
// It fails closed: anything it cannot read as written is an error, never a guess. That covers a variable in
// any mount value (the file holds no env to resolve it with), a merge key, a source relative to a home
// directory, and every shape the generator never writes.
func BindMounts(data []byte, projectDir string) ([]BindMount, error) {
	if !filepath.IsAbs(projectDir) {
		return nil, fmt.Errorf("compose binds: project directory %q is not absolute", projectDir)
	}
	dir := filepath.Clean(projectDir)
	tpl, bad := parseTemplate(data, nil)
	if bad != nil {
		return nil, fmt.Errorf("compose binds: %s", bad[0].Message)
	}
	if len(tpl.mergeLines) > 0 {
		return nil, fmt.Errorf("compose binds: a YAML merge key on line %d", tpl.mergeLines[0])
	}
	root := tpl.root
	if root.Kind != yaml.MappingNode {
		return nil, errors.New("compose binds: the document is not a mapping")
	}
	r := bindReader{dir: dir, vars: tpl.vars}
	var out []BindMount
	for _, kv := range pairs(root) {
		switch kv.key.Value {
		case "include":
			return nil, errors.New("compose binds: a top-level include brings in other compose files, which can't be judged")
		case "services":
			bs, err := r.services(kv.val)
			if err != nil {
				return nil, err
			}
			out = append(out, bs...)
		case "configs", "secrets":
			bs, err := r.fileRefs(kv.val, kv.key.Value)
			if err != nil {
				return nil, err
			}
			out = append(out, bs...)
		case "volumes":
			bs, err := r.devices(kv.val)
			if err != nil {
				return nil, err
			}
			out = append(out, bs...)
		}
	}
	return out, nil
}

type bindReader struct {
	dir  string
	vars map[*yaml.Node]string
}

func (r bindReader) variable(n *yaml.Node) bool { return n != nil && r.vars[n] != "" }

// abs resolves src as docker compose does: an absolute path as is, anything else against the project dir.
func (r bindReader) abs(src, where string) (string, error) {
	switch {
	case strings.HasPrefix(src, "~"):
		return "", fmt.Errorf("compose binds: %s: a source relative to a home directory (%q) can't be judged", where, cut(src, 64))
	case strings.HasPrefix(src, `\`):
		return "", fmt.Errorf("compose binds: %s: a source starting with a backslash (%q) can't be judged", where, cut(src, 64))
	case filepath.IsAbs(src):
		return filepath.Clean(src), nil
	}
	return filepath.Join(r.dir, src), nil
}

func (r bindReader) services(node *yaml.Node) ([]BindMount, error) {
	if node.Kind != yaml.MappingNode {
		return nil, errors.New("compose binds: services is not a mapping")
	}
	var out []BindMount
	for _, svc := range pairs(node) {
		name := svc.key.Value
		if svc.val.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("compose binds: service %q is not a mapping", cut(name, 64))
		}
		for _, f := range pairs(svc.val) {
			switch f.key.Value {
			case "extends", "volumes_from":
				return nil, fmt.Errorf("compose binds: service %q: %s brings in another service's mounts, which can't be judged", cut(name, 64), f.key.Value)
			case "volumes":
				bs, err := r.volumes(name, f.val)
				if err != nil {
					return nil, err
				}
				out = append(out, bs...)
			}
		}
	}
	return out, nil
}

// ServiceDeps is the dependency graph docker compose reads from a compose file: which services a call that
// names some services also starts or restarts.
type ServiceDeps struct {
	// On maps a service to the services it depends on: its depends_on (the list and the mapping form), and the
	// dependencies docker compose adds by itself for links, volumes_from and a network_mode, ipc, pid, uts or
	// cgroup of the form service:<name>.
	On map[string][]string
	// Restarts is set when some dependency restarts its dependents: a depends_on entry with restart set to
	// anything but false, which docker compose also implies for links and the service:<name> modes. docker
	// compose then restarts services a call did not name, as they are, when it restarts or recreates one it
	// did. The generator never writes one.
	Restarts bool
}

// Closure returns names and every service they depend on, directly or through others, sorted.
func (d ServiceDeps) Closure(names ...string) []string {
	seen := map[string]bool{}
	todo := append([]string(nil), names...)
	for len(todo) > 0 {
		n := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		if seen[n] {
			continue
		}
		seen[n] = true
		todo = append(todo, d.On[n]...)
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// DependsOn reads data's dependency graph as docker compose reads it. Like BindMounts it fails closed: a
// variable in anything it follows, a merge key, extends, include, and any shape the generator never writes
// is an error, never a guess.
func DependsOn(data []byte) (ServiceDeps, error) {
	tpl, bad := parseTemplate(data, nil)
	if bad != nil {
		return ServiceDeps{}, fmt.Errorf("compose dependencies: %s", bad[0].Message)
	}
	if len(tpl.mergeLines) > 0 {
		return ServiceDeps{}, fmt.Errorf("compose dependencies: a YAML merge key on line %d", tpl.mergeLines[0])
	}
	if tpl.root.Kind != yaml.MappingNode {
		return ServiceDeps{}, errors.New("compose dependencies: the document is not a mapping")
	}
	d := ServiceDeps{On: map[string][]string{}}
	for _, kv := range pairs(tpl.root) {
		switch kv.key.Value {
		case "include":
			return ServiceDeps{}, errors.New("compose dependencies: a top-level include brings in other compose files, which can't be judged")
		case "services":
			if kv.val.Kind != yaml.MappingNode {
				return ServiceDeps{}, errors.New("compose dependencies: services is not a mapping")
			}
			for _, svc := range pairs(kv.val) {
				on, restarts, err := serviceDeps(svc.key.Value, svc.val, tpl.vars)
				if err != nil {
					return ServiceDeps{}, err
				}
				d.On[svc.key.Value] = append(d.On[svc.key.Value], on...)
				d.Restarts = d.Restarts || restarts
			}
		}
	}
	return d, nil
}

// serviceDeps returns the services one service depends on, and whether one of those dependencies restarts it.
func serviceDeps(name string, svc *yaml.Node, vars map[*yaml.Node]string) (on []string, restarts bool, err error) {
	where := "compose dependencies: service " + quote(cut(name, 64))
	if svc.Kind != yaml.MappingNode {
		return nil, false, fmt.Errorf("%s is not a mapping", where)
	}
	plain := func(n *yaml.Node, what string) (string, error) {
		if n.Kind != yaml.ScalarNode || vars[n] != "" {
			return "", fmt.Errorf("%s: %s that can't be read as written", where, what)
		}
		return n.Value, nil
	}
	list := func(n *yaml.Node, what string) ([]string, error) {
		if n.Kind != yaml.SequenceNode {
			return nil, fmt.Errorf("%s: %s is not a list", where, what)
		}
		var out []string
		for _, e := range n.Content {
			v, err := plain(e, "an entry of "+what)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	}
	for _, f := range pairs(svc) {
		switch f.key.Value {
		case "extends":
			return nil, false, fmt.Errorf("%s: extends brings in another service's definition, which can't be judged", where)
		case "depends_on":
			switch f.val.Kind {
			case yaml.SequenceNode:
				names, err := list(f.val, "depends_on")
				if err != nil {
					return nil, false, err
				}
				on = append(on, names...)
			case yaml.MappingNode:
				for _, e := range pairs(f.val) {
					on = append(on, e.key.Value)
					switch {
					case e.val.Kind == yaml.MappingNode:
						for _, o := range pairs(e.val) {
							// Intentional: anything but a plain false (a variable included) counts as a restart.
							if o.key.Value == "restart" && !(o.val.Kind == yaml.ScalarNode && vars[o.val] == "" && strings.EqualFold(o.val.Value, "false")) {
								restarts = true
							}
						}
					case e.val.Kind == yaml.ScalarNode && e.val.Tag == "!!null":
					default:
						return nil, false, fmt.Errorf("%s: the depends_on entry %s is neither empty nor a mapping", where, quote(cut(e.key.Value, 64)))
					}
				}
			default:
				return nil, false, fmt.Errorf("%s: depends_on is neither a list nor a mapping", where)
			}
		case "links":
			links, err := list(f.val, "links")
			if err != nil {
				return nil, false, err
			}
			for _, l := range links {
				svcName, _, _ := strings.Cut(l, ":")
				on, restarts = append(on, svcName), true
			}
		case "volumes_from":
			froms, err := list(f.val, "volumes_from")
			if err != nil {
				return nil, false, err
			}
			for _, v := range froms {
				if !strings.HasPrefix(v, "container:") {
					svcName, _, _ := strings.Cut(v, ":")
					on = append(on, svcName)
				}
			}
		case "network_mode", "ipc", "pid", "uts", "cgroup":
			v, err := plain(f.val, f.key.Value)
			if err != nil {
				return nil, false, err
			}
			if dep, ok := strings.CutPrefix(v, "service:"); ok {
				on, restarts = append(on, dep), true
			}
		}
	}
	return on, restarts, nil
}

func (r bindReader) volumes(svc string, node *yaml.Node) ([]BindMount, error) {
	where := "service " + quote(cut(svc, 64))
	if node.Kind != yaml.SequenceNode {
		return nil, fmt.Errorf("compose binds: %s: volumes is not a list", where)
	}
	var out []BindMount
	for _, e := range node.Content {
		var src, target, typ string
		readOnly := false
		switch e.Kind {
		case yaml.ScalarNode:
			if r.variable(e) {
				return nil, fmt.Errorf("compose binds: %s: a volume entry holds a variable", where)
			}
			sv, perr := parseShortVolume(e.Value)
			if perr != "" {
				return nil, fmt.Errorf("compose binds: %s: volume entry %s: %s", where, quote(cut(e.Value, 200)), perr)
			}
			src, target, readOnly = sv.source, sv.target, sv.mode == "ro"
		case yaml.MappingNode:
			for _, f := range pairs(e) {
				if r.variable(f.val) {
					return nil, fmt.Errorf("compose binds: %s: volume option %s holds a variable", where, quote(cut(f.key.Value, 64)))
				}
				switch f.key.Value {
				case "type":
					typ = f.val.Value
				case "source":
					src = f.val.Value
				case "target":
					target = f.val.Value
				case "read_only":
					readOnly = f.val.Value == "true"
				}
			}
			if typ == "tmpfs" || typ == "npipe" {
				continue
			}
		default:
			return nil, fmt.Errorf("compose binds: %s: a volume entry of an unknown shape", where)
		}
		// The validator's reading: a declared bind, or any source shaped like a path, is a host path.
		if typ != "bind" && !isBindSource(src) {
			continue
		}
		if src == "" {
			return nil, fmt.Errorf("compose binds: %s: a bind without a source", where)
		}
		abs, err := r.abs(src, where)
		if err != nil {
			return nil, err
		}
		out = append(out, BindMount{Service: svc, Source: abs, Target: target, ReadOnly: readOnly})
	}
	return out, nil
}

// fileRefs returns the `file:` of each top-level config or secret: compose bind mounts it read-only into
// the services that use it.
func (r bindReader) fileRefs(node *yaml.Node, kind string) ([]BindMount, error) {
	if node.Kind != yaml.MappingNode {
		return nil, nil
	}
	var out []BindMount
	for _, entry := range pairs(node) {
		if entry.val.Kind != yaml.MappingNode {
			continue
		}
		for _, f := range pairs(entry.val) {
			if f.key.Value != "file" {
				continue
			}
			where := kind + " " + quote(cut(entry.key.Value, 64))
			if r.variable(f.val) || f.val.Kind != yaml.ScalarNode {
				return nil, fmt.Errorf("compose binds: %s: a file that can't be read as written", where)
			}
			abs, err := r.abs(f.val.Value, where)
			if err != nil {
				return nil, err
			}
			out = append(out, BindMount{Source: abs, ReadOnly: true})
		}
	}
	return out, nil
}

// devices returns the path device of each top-level volume (`driver_opts: {type: none, o: bind, device:
// <path>}` makes a named volume a host bind), as writable.
func (r bindReader) devices(node *yaml.Node) ([]BindMount, error) {
	if node.Kind != yaml.MappingNode {
		return nil, nil
	}
	var out []BindMount
	for _, entry := range pairs(node) {
		if entry.val.Kind != yaml.MappingNode {
			continue
		}
		for _, f := range pairs(entry.val) {
			if f.key.Value != "driver_opts" || f.val.Kind != yaml.MappingNode {
				continue
			}
			for _, o := range pairs(f.val) {
				if o.key.Value != "device" {
					continue
				}
				where := "volume " + quote(cut(entry.key.Value, 64))
				if r.variable(o.val) {
					return nil, fmt.Errorf("compose binds: %s: a device holds a variable", where)
				}
				if !isBindSource(o.val.Value) {
					continue
				}
				abs, err := r.abs(o.val.Value, where)
				if err != nil {
					return nil, err
				}
				out = append(out, BindMount{Source: abs})
			}
		}
	}
	return out, nil
}
