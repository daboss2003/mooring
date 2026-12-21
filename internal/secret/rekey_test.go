package secret

import (
	"bytes"
	"testing"
)

// Rekey leaves a value under the current key as it is, seals one under the previous key again under
// the current key, and refuses one under neither.
func TestCipherRekey(t *testing.T) {
	oldKey, newKey, other := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32)
	before, _ := NewCipher(oldKey, nil)
	after, _ := NewCipher(newKey, oldKey)
	stranger, _ := NewCipher(other, nil)
	onlyNew, _ := NewCipher(newKey, nil)

	underOld, _ := before.Seal([]byte("value"))
	out, changed, err := after.Rekey(underOld)
	if err != nil || !changed || bytes.Equal(out, underOld) {
		t.Fatalf("a value under the previous key: changed=%v err=%v", changed, err)
	}
	if pt, err := onlyNew.Open(out); err != nil || string(pt) != "value" {
		t.Fatalf("the re-keyed value must open with the current key alone: %q %v", pt, err)
	}

	underNew, _ := after.Seal([]byte("value"))
	if out, changed, err := after.Rekey(underNew); err != nil || changed || !bytes.Equal(out, underNew) {
		t.Errorf("a value under the current key comes back as is: changed=%v err=%v", changed, err)
	}

	underOther, _ := stranger.Seal([]byte("value"))
	if _, changed, err := after.Rekey(underOther); err != ErrDecrypt || changed {
		t.Errorf("a value under neither key: changed=%v err=%v, want ErrDecrypt", changed, err)
	}
	if _, _, err := after.Rekey([]byte("short")); err != ErrDecrypt {
		t.Errorf("a malformed value: %v, want ErrDecrypt", err)
	}
	if _, changed, err := onlyNew.Rekey(underOld); err != ErrDecrypt || changed {
		t.Errorf("without a previous key an old value can't be opened: changed=%v err=%v", changed, err)
	}
	if after.HasPrevious() == false || onlyNew.HasPrevious() {
		t.Error("HasPrevious")
	}
}
