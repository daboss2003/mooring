package yamldiag

import "errors"

// ErrDecoderPanic is what Safe returns when the YAML decoder panicked.
var ErrDecoderPanic = errors.New("yaml: this document can't be decoded (a merge key \"<<\" next to a key that is not text)")

// Safe runs decode and turns a panic into ErrDecoderPanic.
// Intentional: yaml.v3 panics, it does not return an error, on some documents (a mapping with a
// merge key next to a key that is a list, decoded into a struct or a map: "{<<, [0]}"). A file with
// that in it is refused like any other; the panic must not end the process.
func Safe(decode func() error) (err error) {
	defer func() {
		if recover() != nil {
			err = ErrDecoderPanic
		}
	}()
	return decode()
}
