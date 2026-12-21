// Package schemas builds the JSON Schemas of Mooring's three YAML documents: config.yaml, the App
// definition (mooring.yaml) and the Host definition. They are generated from the Go types the
// decoders read into (internal/jsonschema) plus the side tables in tables.go, committed under
// site/schema/ (published with the site and shipped in the package), and printed by
// `mooring config schema`.
//
// The schemas are editor aids. config.Parse, definition.Parse and definition.ParseHost decide what
// is accepted; a schema never does.
package schemas

import (
	"fmt"
	"reflect"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/jsonschema"
)

// BaseURL is where the schemas are published: the release copies site/ to the site's root.
const BaseURL = "https://daboss2003.github.io/mooring/schema/"

// Schema names, as `mooring config schema <name>` takes them.
const (
	NameConfig  = "config"
	NameMooring = "mooring"
	NameHost    = "host"
)

// Names lists the schema names, the default first.
func Names() []string { return []string{NameConfig, NameMooring, NameHost} }

// File is the file name of schema name under site/schema/ and BaseURL.
func File(name string) string { return name + ".schema.json" }

// ByName returns the schema called name.
func ByName(name string) ([]byte, error) {
	switch name {
	case NameConfig:
		return Config()
	case NameMooring:
		return Mooring()
	case NameHost:
		return Host()
	}
	return nil, fmt.Errorf("unknown schema %q", name)
}

// Config is the schema of config.yaml.
func Config() ([]byte, error) {
	o := configOptions()
	o.ID = BaseURL + File(NameConfig)
	o.Title = "Mooring config.yaml"
	o.Description = "The host configuration file of Mooring. `mooring config check` is the authority on what is accepted."
	return jsonschema.Generate(reflect.TypeOf(config.Config{}), o)
}

// Mooring is the schema of an App definition (mooring.yaml).
func Mooring() ([]byte, error) {
	o := appOptions()
	o.ID = BaseURL + File(NameMooring)
	o.Title = "Mooring app definition (mooring.yaml)"
	o.Description = "An app's definition file, kind: App. `mooring validate` is the authority on what is accepted."
	return jsonschema.Generate(reflect.TypeOf(definition.Definition{}), o)
}

// Host is the schema of a Host definition.
func Host() ([]byte, error) {
	o := hostOptions()
	o.ID = BaseURL + File(NameHost)
	o.Title = "Mooring host definition"
	o.Description = "The host-level definition file, kind: Host. `mooring validate` is the authority on what is accepted."
	return jsonschema.Generate(reflect.TypeOf(definition.Host{}), o)
}
