package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/secret"
	"github.com/daboss2003/mooring/internal/store"
)

// `mooring secret import` reads the app's environment and saves the import in one transaction: a save the
// server makes through its own connection while the import is worked out (a deploy minting a generate:
// secret, MINTED) is never overwritten by it. Either the import's save is refused and says so (the store
// was changed after the import read it), or it is made over the minted value; the minted value stays either
// way. An import saved over its earlier read would drop it.
func TestSecretImportKeepsAServerSaveMadeMeanwhile(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	db, err := store.Open(filepath.Join(dataDir, "mooring.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cipher, err := secret.NewCipher(make([]byte, 32), nil) // cliHost's key
	if err != nil {
		t.Fatal(err)
	}
	server := envstore.New(db, cipher)
	if _, err := server.Save(context.Background(), "shop", []envstore.Entry{{Key: "KEEP", Value: secret.New("1")}}, "op"); err != nil {
		t.Fatal(err)
	}
	envPath := filepath.Join(t.TempDir(), "app.env")
	if err := os.WriteFile(envPath, []byte("LOG_LEVEL=info\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	mint := make(chan error, 1)
	calls := 0
	secretImportChangeHook = func() {
		calls++
		go func() {
			_, err := server.Update(context.Background(), "shop", "generate", func(cur []envstore.Entry) ([]envstore.Entry, bool) {
				return append(append([]envstore.Entry(nil), cur...), envstore.Entry{Key: "MINTED", Value: secret.New("first-password"), Secret: true}), true
			})
			mint <- err
		}()
		// The import's transaction holds the write lock from its start (store: _txlock=immediate), so the
		// mint waits for it and saves after the import; give it a moment to try first.
		select {
		case err := <-mint:
			mint <- err
		case <-time.After(300 * time.Millisecond):
		}
	}
	t.Cleanup(func() { secretImportChangeHook = nil })

	var importErr error
	out := captureStdout(t, func() {
		importErr = cmdSecretImport([]string{"--config", cfgPath, "--slug", "shop", "--from", envPath})
	})
	select {
	case err := <-mint:
		if err != nil {
			t.Fatalf("mint: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the mint never saved")
	}
	if calls != 1 {
		t.Fatalf("the import's change ran %d times, want 1", calls)
	}

	entries, _, err := server.Current("shop")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, e := range entries {
		got[e.Key] = e.Value.Reveal()
	}
	if got["MINTED"] != "first-password" {
		t.Fatalf("the import dropped the value the server saved meanwhile: %v (import error %v)", got, importErr)
	}
	rows := cliRows(t, dataDir, "secret_import")
	if len(rows) != 1 {
		t.Fatalf("secret_import rows = %d, want 1", len(rows))
	}
	if importErr != nil {
		t.Fatalf("the import failed instead of waiting for the server's save: %v", importErr)
	}
	if got["LOG_LEVEL"] != "info" || got["KEEP"] != "1" || len(got) != 3 || rows[0].Outcome != "ok" || !strings.Contains(out, `imported into "shop": 1 added`) {
		t.Errorf("import saved: env %v, audit %+v\n%s", got, rows[0], out)
	}
}
