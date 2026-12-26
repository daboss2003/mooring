package cfgfile

import (
	"strings"
	"testing"
	"time"
)

// Armour lines put together so no key-shaped literal is in the source (push protection).
var (
	pgpKey  = "-----BEGIN PGP " + "PRIVATE KEY BLOCK-----\n\nlQdGBGN0ZXN0\n-----END PGP " + "PRIVATE KEY BLOCK-----\n"
	ssh2Key = "---- BEGIN SSH2 ENCRYPTED " + "PRIVATE KEY ----\nComment: \"rsa-key\"\nP2/56wAAA\n---- END SSH2 ENCRYPTED " + "PRIVATE KEY ----\n"
)

// Every private-key armour Mooring knows: PEM (any type), OpenSSH's, PGP's and SSH2's (RFC 4716, ssh.com).
// Public keys, certificates and look-alikes are not.
func TestHasPrivateKey(t *testing.T) {
	for _, k := range []string{
		"-----BEGIN " + "PRIVATE KEY-----\nx\n",
		"-----BEGIN RSA " + "PRIVATE KEY-----\nx\n",
		"-----BEGIN EC " + "PRIVATE KEY-----\n",
		"-----BEGIN ENCRYPTED " + "PRIVATE KEY-----\n",
		"-----BEGIN OPENSSH " + "PRIVATE KEY-----\n",
		"cert first\n-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n-----BEGIN " + "PRIVATE KEY-----\n",
		pgpKey,
		ssh2Key,
		"---- BEGIN SSH2 " + "PRIVATE KEY ----\n",
	} {
		if !HasPrivateKey([]byte(k)) {
			t.Errorf("missed: %q", k)
		}
	}
	for _, k := range []string{
		"-----BEGIN CERTIFICATE-----\nx\n",
		"-----BEGIN PUBLIC KEY-----\nx\n",
		"-----BEGIN PGP PUBLIC KEY BLOCK-----\nx\n",
		"-----BEGIN PGP SIGNATURE-----\nx\n",
		"---- BEGIN SSH2 PUBLIC KEY ----\nx\n",
		"ssh-ed25519 AAAAC3Nza",
		"BEGIN PRIVATE KEY",
		"-----BEGIN private KEY-----",
	} {
		if HasPrivateKey([]byte(k)) {
			t.Errorf("false positive: %q", k)
		}
	}
}

// The config-file and env lint refuses the new forms too, with the same reason as a PEM key.
func TestLiteralSecretLintPrivateKeys(t *testing.T) {
	for _, k := range []string{pgpKey, ssh2Key, "-----BEGIN RSA " + "PRIVATE KEY-----\nMII\n"} {
		reason, hit := LiteralSecretLint([]byte("key = " + k))
		if !hit || reason != "contains a private key — bind it as {{hm.secret:KEY}} instead of pasting it" {
			t.Errorf("%q: %v %q", k, hit, reason)
		}
	}
}

// The match stays linear: RE2, and a long run of dashes and BEGINs is a few milliseconds.
func TestHasPrivateKeyLinear(t *testing.T) {
	b := []byte(strings.Repeat("---- BEGIN SSH2 -----BEGIN A ", 1<<15))
	start := time.Now()
	if HasPrivateKey(b) {
		t.Fatal("match")
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("took %v on %d bytes", took, len(b))
	}
}
