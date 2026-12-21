package definition

import "testing"

// Abuse: yaml.v3 panics (it does not return an error) when it decodes a mapping that has a merge
// key next to a key that is a list into a struct: {<<, [0]}. A mooring file comes from a repository,
// so none of the readers may let that panic out: a panic outside a request handler ends the process.
func TestReadersSurviveInputsThatPanicTheYAMLDecoder(t *testing.T) {
	for _, in := range []string{
		"{<<, [0]}\n",
		"metadata: {<<, [0]}\n",
		"kind: App\nmetadata: {slug: a, <<, [0]}\n",
		"? <<\n? [0]\n",
		"metadata:\n  <<:\n  ? [0]\n  : 1\n",
		"apiVersion: mooring/v1\nkind: App\nmetadata: {slug: a}\nspec: {<<, [0]}\n",
	} {
		for name, fn := range map[string]func() error{
			"Kind":         func() error { _, err := Kind([]byte(in)); return err },
			"PeekMetadata": func() error { PeekMetadata([]byte(in)); return nil },
			"Parse":        func() error { _, err := Parse([]byte(in)); return err },
			"ParseHost":    func() error { _, err := ParseHost([]byte(in)); return err },
		} {
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Errorf("%s panics on %q: %v", name, in, r)
					}
				}()
				err := fn()
				// The two peeking readers look at one key each and may not reach the bad mapping;
				// the full parsers always refuse the file.
				if (name == "Parse" || name == "ParseHost") && err == nil {
					t.Errorf("%s(%q) = nil error, want a refusal", name, in)
				}
			}()
		}
	}
}

// The readers still read what they read before.
func TestPeekReadersStillRead(t *testing.T) {
	raw := []byte("apiVersion: mooring/v1\nkind: App\nmetadata:\n  slug: shop\n  name: Shop\n")
	if k, err := Kind(raw); err != nil || k != "App" {
		t.Errorf("Kind = %q, %v", k, err)
	}
	if slug, name := PeekMetadata(raw); slug != "shop" || name != "Shop" {
		t.Errorf("PeekMetadata = %q, %q", slug, name)
	}
}
