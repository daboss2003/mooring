package serverinfo

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A file that grows between the size check and the read (an active log) is never read past maxRead.
func TestFileBrowserReadNeverPassesTheCap(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "app.log")
	if err := os.WriteFile(p, []byte(strings.Repeat("a", 100)), 0o644); err != nil {
		t.Fatal(err)
	}
	b := NewFileBrowser([]Root{{Name: "logs", Path: root}}, nil, 1000, 200)
	readHook = func() {
		f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = f.WriteString(strings.Repeat("b", 10_000))
		_ = f.Close()
	}
	t.Cleanup(func() { readHook = nil })
	data, _, err := b.Read("logs", "app.log")
	if !errors.Is(err, ErrTooBig) {
		t.Fatalf("a file that grew past the cap while it was read: err = %v, %d bytes returned", err, len(data))
	}
}
