package schemas

import (
	"encoding/json"
	"fmt"
	"reflect"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/jsonschema"
	"github.com/daboss2003/mooring/internal/sandbox"
)

// What the Go types do not say: the shapes of the types that decode themselves, and the closed
// value sets that live in validation. Every entry names the code it mirrors; the tests in this
// package check each one against the real decoder and validation, so an entry that drifts fails.
//
// An enum lists "" where validation accepts the empty string as "unset" (`mode: ""`). The
// generator accepts it without making it a member of the set, so an editor does not offer it as a
// completion: omitting the key says the same thing.

// durationPattern is config.ParseDuration's grammar: whole days ("30d"), or Go's
// time.ParseDuration (one or more number+unit pairs, units ns us µs ms s m h, or a bare 0). The
// ranges both enforce (36500 days, int64 nanoseconds) are not expressed.
const durationPattern = `^([0-9]+d|[+-]?(0|(([0-9]+(\.[0-9]*)?|\.[0-9]+)(ns|us|µs|μs|ms|s|m|h))+))$`

// durationSchema is config.Duration (Duration.UnmarshalYAML): the scalar's text given to
// ParseDuration, so an unquoted 0 is a duration too. No value leaves the duration unset.
var durationSchema = raw(`{"anyOf": [{"type": "string", "pattern": %s}, {"type": "integer", "enum": [0]}, {"type": "null"}]}`, quote(durationPattern))

// The object shapes below carry a title: an editor names the shape by it in its messages (without
// one it borrows the title of the whole schema).

// argSchema is one argument of an exec array ([]string), as the generator writes a string: yaml.v3
// stores an unquoted number or boolean as its text (commands are commonly written `[sleep, 30]`)
// and drops a null item.
const argSchema = `{"type": ["string", "number", "boolean", "null"]}`

// healthcheckSchema is definition.Healthcheck (Healthcheck.UnmarshalYAML): the exec array, or a
// mapping of test plus the timing keys, where a timing key may be null, or no value (no
// healthcheck). test itself may not be null. A timing key is any scalar to the decoder;
// validateHealthcheck then wants a duration, which an unquoted number is only for start_period: 0.
var healthcheckSchema = raw(`{"anyOf": [
	{"type": "array", "items": %[1]s},
	{"title": "healthcheck with timing", "type": "object", "additionalProperties": false, "required": ["test"], "properties": {
		"test": {"type": "array", "items": %[1]s},
		"interval": {"type": ["string", "null"]},
		"timeout": {"type": ["string", "null"]},
		"retries": {"type": ["integer", "null"]},
		"start_period": {"anyOf": [{"type": ["string", "null"]}, {"type": "integer", "enum": [0]}]}
	}},
	{"type": "null"}
]}`, argSchema)

// nameSchema is a name inside a type that decodes itself ({ secret: NAME }): the decoder takes the
// text of any scalar (a secret may be called `true`), and refuses no value.
const nameSchema = `{"type": ["string", "number", "boolean"]}`

// envValueSchema is definition.EnvValue (EnvValue.UnmarshalYAML): a scalar literal (any scalar: the
// text is the value; no value is the empty string), or { secret: NAME[, optional: BOOL] }.
// optional is read by its YAML tag, not into a Go bool: only true and false, never yes or on.
var envValueSchema = raw(`{"anyOf": [
	{"type": ["string", "number", "boolean", "null"]},
	{"title": "secret reference", "type": "object", "additionalProperties": false, "required": ["secret"], "properties": {
		"secret": %s,
		"optional": {"type": "boolean"}
	}}
]}`, nameSchema)

// bindingSchema is definition.Binding (Binding.UnmarshalYAML): a scalar literal, or a mapping with
// exactly one of secret, env, app, cert. app's only field is slug (validAppFields).
var bindingSchema = raw(`{"anyOf": [
	{"type": ["string", "number", "boolean", "null"]},
	{"title": "secret binding", "type": "object", "additionalProperties": false, "required": ["secret"], "properties": {"secret": %[1]s}},
	{"title": "env binding", "type": "object", "additionalProperties": false, "required": ["env"], "properties": {"env": %[1]s}},
	{"title": "app binding", "type": "object", "additionalProperties": false, "required": ["app"], "properties": {"app": {"type": "string", "enum": ["slug"]}}},
	{"title": "cert binding", "type": "object", "additionalProperties": false, "required": ["cert"], "properties": {"cert": %[1]s}}
]}`, nameSchema)

func quote(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// raw is a side-table schema; it panics at init on text that is not JSON.
func raw(format string, a ...any) json.RawMessage {
	s := format
	if len(a) > 0 {
		s = fmt.Sprintf(format, a...)
	}
	if !json.Valid([]byte(s)) {
		panic("schemas: side table is not JSON: " + s)
	}
	return json.RawMessage(s)
}

func configOptions() jsonschema.Options {
	return jsonschema.Options{
		Types: map[reflect.Type]json.RawMessage{
			reflect.TypeOf(config.Duration(0)): durationSchema,
		},
		// Each set is a check in (*Config).Problems or a function it calls.
		Enums: map[string][]string{
			"edge.mode":                   {string(config.EdgeManaged), string(config.EdgeExternal), ""},                      // switch c.Edge.Mode
			"users[].role":                {string(config.RoleOwner), string(config.RoleDeployer), string(config.RoleViewer)}, // validRole
			"cookie.prefix":               {"__Host-", "__Secure-", ""},                                                       // switch c.Cookie.Prefix
			"caddy_editor.mode":           {string(config.EditorStrict), string(config.EditorReview), ""},
			"compose_validation.mode":     {string(config.EditorStrict), string(config.EditorReview), ""},
			"server.build_concurrency":    {"auto", "serial", "parallel", ""},                                                                     // validateServer
			"security_logs.response.mode": {"off", "recommend", "enforce", ""},                                                                    // validateSecurityLogs
			"settings_lock":               {config.SettingsLockNoneName, string(config.SettingsLockSecurity), string(config.SettingsLockAll), ""}, // Problems
		},
	}
}

// opsInterfaceEnums are the closed sets of an ops_interface block (validateOIFields,
// validateOpsAlerts), at prefix.
func opsInterfaceEnums(enums map[string][]string, prefix string) {
	enums[prefix+".mode"] = []string{"auto", "rich", "basic", ""}
	enums[prefix+".alerts[].when"] = []string{"increases", "above", "above_usual"}
	enums[prefix+".alerts[].severity"] = []string{"low", "medium", "high", "critical", ""}
}

func appOptions() jsonschema.Options {
	const svc = "spec.compose.services.*"
	enums := map[string][]string{
		"apiVersion":          {definition.APIVersion},          // validateEnvelope
		"kind":                {"App"},                          // validateEnvelope
		"spec.compose.source": {definition.SourceGenerated, ""}, // (*Spec).validate

		svc + ".restart":                   {"no", "always", "on-failure", "unless-stopped", ""},                     // validRestart
		svc + ".ports[].protocol":          {"tcp", "udp", ""},                                                       // validateServices
		svc + ".build.language":            {"auto", "node", "python", "go", "ruby", "php", "static", "generic", ""}, // buildLanguages
		svc + ".self_healing.on_unhealthy": {definition.OnUnhealthyRestart, definition.OnUnhealthyNotify, ""},        // validateServices

		"spec.edge.routes[].upstream_scheme": {"http", "https", ""},                                                                                          // validateEdge
		"spec.edge.routes[].lb":              {"least_conn", "round_robin", "ip_hash", "cookie", ""},                                                         // edge.ValidLB
		"spec.edge.l4_routes[].protocol":     {"tcp", "udp"},                                                                                                 // validateEdge
		"spec.edge.l4_routes[].tls":          {"passthrough", ""},                                                                                            // validateEdge ("terminate" is refused)
		"spec.edge.l4_routes[].lb":           {"round_robin", "least_conn", "hash_client_ip", ""},                                                            // validateEdge
		"spec.edge.l4_routes[].forward":      {"proxy", "kernel", ""},                                                                                        // validateEdge
		"spec.scaling[].metrics[].source":    {"ops", "edge"},                                                                                                // validateScaling
		"spec.setup.trigger":                 {sandbox.TriggerNever, sandbox.TriggerOnDemand, sandbox.TriggerOnFirstDeploy, sandbox.TriggerBeforeEachDeploy}, // sandbox.ScriptSet.Validate
	}
	opsInterfaceEnums(enums, "spec.ops_interface")
	opsInterfaceEnums(enums, svc+".ops_interface")
	return jsonschema.Options{
		Types: map[reflect.Type]json.RawMessage{
			reflect.TypeOf(definition.Healthcheck{}): healthcheckSchema,
			reflect.TypeOf(definition.EnvValue{}):    envValueSchema,
			reflect.TypeOf(definition.Binding{}):     bindingSchema,
		},
		Enums: enums,
		// (*Spec).validate refuses both whenever they are set ("no longer supported").
		Omit: []string{"spec.compose.path", "spec.compose.inline"},
	}
}

func hostOptions() jsonschema.Options {
	return jsonschema.Options{
		Enums: map[string][]string{
			"apiVersion": {definition.APIVersion}, // (*Host).validateEnvelope
			"kind":       {"Host"},                // (*Host).validateEnvelope
		},
	}
}
