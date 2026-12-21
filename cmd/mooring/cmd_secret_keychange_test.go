package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/secret"
)

// `secret import` writes under encryption_key, so it runs only when that can't strand the value: never
// with keys serve would refuse for an unfinished change, and never with encryption_key_previous set
// before a pass has recorded that change as done. Otherwise the import seals a value under a key the
// change then leaves behind.
func TestSecretImportFollowsTheKeyChangeRecord(t *testing.T) {
	cases := []struct {
		name      string
		rec       *keyChange
		cur, prev []byte
		refused   bool
	}{
		{"moving, a third key with the old key as previous", &keyChange{From: keyFingerprint(rotOldKey), To: keyFingerprint(rotNewKey), State: keyChangeMoving}, rotOtherKey, rotOldKey, true},
		{"moving, the change's two keys (not done yet)", &keyChange{From: keyFingerprint(rotOldKey), To: keyFingerprint(rotNewKey), State: keyChangeMoving}, rotNewKey, rotOldKey, true},
		{"no record, previous set (service not started since the change)", nil, rotNewKey, rotOldKey, true},
		{"done for these keys, previous still set", &keyChange{From: keyFingerprint(rotOldKey), To: keyFingerprint(rotNewKey), State: keyChangeDone}, rotNewKey, rotOldKey, false},
		{"no record, no previous", nil, rotOldKey, nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, dataDir := cliHost(t)
			sealKeyCheck(t, dataDir, rotOldKey)
			db := openTestDB(t, dataDir)
			if tc.rec != nil {
				if err := writeKeyChange(db, *tc.rec); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := envstore.New(db, cipherOf(t, rotOldKey, nil)).Save(context.Background(), "shop",
				[]envstore.Entry{{Key: "LOG_LEVEL", Value: secret.New("debug")}}, "op"); err != nil {
				t.Fatal(err)
			}
			before, _ := envstore.New(db, cipherOf(t, rotOldKey, nil)).Versions("shop")
			db.Close()

			setKeys(t, cfgPath, tc.cur, tc.prev)
			envPath := filepath.Join(t.TempDir(), "app.env")
			if err := os.WriteFile(envPath, []byte("LOG_LEVEL=info\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			var err error
			captureStdout(t, func() { err = cmdSecretImport([]string{"--config", cfgPath, "--slug", "shop", "--from", envPath}) })
			db = openTestDB(t, dataDir)
			defer db.Close()
			after, _ := envstore.New(db, cipherOf(t, rotOldKey, nil)).Versions("shop")
			if tc.refused {
				if err == nil {
					t.Fatal("secret import must be refused")
				}
				if len(after) != len(before) {
					t.Errorf("a refused import wrote a version: %d → %d", len(before), len(after))
				}
				return
			}
			if err != nil {
				t.Fatalf("secret import: %v", err)
			}
		})
	}
}
