package main

import (
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/apitoken"
	"github.com/daboss2003/mooring/internal/crypto"
)

// New password hashes (hash-password, config init) cost 19 MiB of memory and 2 passes.
func TestHashPasswordDefaultCost(t *testing.T) {
	h, err := hashOwnerPassword("correct horse battery", defaultArgon2MemMiB)
	if err != nil {
		t.Fatal(err)
	}
	p, _, _, err := crypto.ParseArgon2(h)
	if err != nil || p.Memory != 19456 || p.Time != 2 || p.Parallelism != 1 {
		t.Errorf("hash %q (%v): want m=19456,t=2,p=1", h, err)
	}
	if ok, err := crypto.VerifyPassword(h, []byte("correct horse battery")); err != nil || !ok {
		t.Errorf("the new hash does not verify its password (%v)", err)
	}
	// hash-password's flag defaults to it (config init hashes with the constant itself).
	usage := captureStderr(t, func() { _ = cmdHashPassword([]string{"-h"}) })
	if !strings.Contains(usage, "-memory-mib") || !strings.Contains(usage, "(default 19)") {
		t.Errorf("hash-password usage %q: want --memory-mib with default 19", usage)
	}
}

// captureStderr returns what fn writes to os.Stderr.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stderr
	os.Stderr = w
	defer func() { os.Stderr = orig }()
	out := make(chan string)
	go func() { b, _ := io.ReadAll(r); out <- string(b) }()
	fn()
	_ = w.Close()
	return <-out
}

// A hash made before the default changed (8 MiB) still signs in: verifying reads the cost from the
// hash string, never from the default.
func TestOldEightMiBHashStillVerifies(t *testing.T) {
	const old = "$argon2id$v=19$m=8192,t=2,p=1$4jT9/AFQfbik/QOGHuu1DQ$MUlSCwlH1JkXtA171Wt+0UnD+T9yPsNqG0HMvAY3Hc4"
	if ok, err := crypto.VerifyPassword(old, []byte("an old eight mebibyte password")); err != nil || !ok {
		t.Errorf("an 8 MiB hash no longer verifies (%v)", err)
	}
	if ok, _ := crypto.VerifyPassword(old, []byte("another password")); ok {
		t.Error("an 8 MiB hash verifies a wrong password")
	}
}

// API tokens (32 random bytes) and the decoy hash an unknown token id is checked against keep the
// 8 MiB parameters: only password hashes moved to 19 MiB.
func TestTokenHashesStayAtEightMiB(t *testing.T) {
	if p := crypto.DefaultArgon2Params; p.Memory != 8*1024 || p.Time != 2 || p.Parallelism != 1 {
		t.Errorf("crypto.DefaultArgon2Params = %+v; the token and decoy parameters are m=8192,t=2,p=1", p)
	}
	m, err := apitoken.Mint([]string{"status:read"}, []string{"192.0.2.0/24"}, time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(m.Record.Hash, "$m=8192,t=2,p=1$") {
		t.Errorf("token hash %q: want m=8192,t=2,p=1", m.Record.Hash)
	}
}
