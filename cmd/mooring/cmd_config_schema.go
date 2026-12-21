package main

import (
	"io"
	"slices"
	"strings"

	"github.com/daboss2003/mooring/internal/schemas"
)

// cmdConfigSchema is `mooring config schema [config|mooring|host]`: the JSON Schema on stdout, the
// same bytes as the file published under schemas.BaseURL and packaged in /usr/share/mooring/schema/.
// It reads no file: the schema is generated from the types this binary decodes into.
func cmdConfigSchema(args []string, stdout io.Writer) error {
	use := "usage: mooring config schema [" + strings.Join(schemas.Names(), "|") + "]"
	name := schemas.NameConfig
	switch {
	case len(args) > 1:
		return usageError("%s", use)
	case len(args) == 1:
		name = args[0]
	}
	if !slices.Contains(schemas.Names(), name) {
		return usageError("unknown schema %q\n%s", name, use)
	}
	raw, err := schemas.ByName(name)
	if err != nil {
		return err
	}
	_, err = stdout.Write(raw)
	return err
}
