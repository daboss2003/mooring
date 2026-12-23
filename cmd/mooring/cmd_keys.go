package main

import (
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/crypto"
	"github.com/daboss2003/mooring/internal/secret"
	"github.com/daboss2003/mooring/internal/store"
	"golang.org/x/term"
)

// readSecretTTY reads a secret from the controlling terminal with echo off.
// Secrets are NEVER read from argv or the environment (plan §5.1).
func readSecretTTY(prompt string) (string, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", errors.New("no controlling terminal; run this over an interactive SSH session")
	}
	defer tty.Close()
	fmt.Fprint(tty, prompt)
	b, err := term.ReadPassword(int(tty.Fd()))
	fmt.Fprintln(tty)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func cmdGenKey(args []string) error {
	fs := flag.NewFlagSet("gen-key", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	fmt.Printf("encryption_key: %q\n", newEncryptionKey())
	fmt.Fprintln(os.Stderr, "Paste this into /etc/mooring/config.yaml (root:mooring, mode 0640). Back it up offsite, separately from the DB.")
	return nil
}

// newEncryptionKey is a new encryption_key value: 32 random bytes, base64 (gen-key, config init).
func newEncryptionKey() string {
	return base64.StdEncoding.EncodeToString(crypto.RandomBytes(32))
}

// minPasswordLen is the shortest password hash-password and config init accept.
const minPasswordLen = 12

// hashOwnerPassword is the argon2id auth.password_hash of pw with memMiB of memory cost
// (hash-password, config init). The caller checks the length.
func hashOwnerPassword(pw string, memMiB uint) (string, error) {
	if err := checkArgon2MemMiB(memMiB); err != nil {
		return "", err
	}
	params := crypto.DefaultArgon2Params
	params.Memory = uint32(memMiB) * 1024 // #nosec G115 -- bounded by checkArgon2MemMiB: the KiB fit in 32 bits
	return crypto.HashPassword([]byte(pw), params)
}

// maxArgon2MemMiB is the largest memory cost argon2id takes: its cost is KiB in 32 bits.
const maxArgon2MemMiB = math.MaxUint32 / 1024

// checkArgon2MemMiB refuses a memory cost argon2id can't take. Past maxArgon2MemMiB the KiB would
// wrap around to a much smaller cost (4194305 MiB to 1 MiB), and 0 is no cost at all.
func checkArgon2MemMiB(memMiB uint) error {
	if memMiB == 0 || memMiB > maxArgon2MemMiB {
		return fmt.Errorf("--memory-mib must be from 1 to %d", maxArgon2MemMiB)
	}
	return nil
}

// defaultArgon2MemMiB is the memory cost of new password hashes: hash-password's default --memory-mib
// and config init's. Older 8 MiB hashes keep verifying (the cost is read from the hash); API tokens keep
// crypto.DefaultArgon2Params.
const defaultArgon2MemMiB = 19

// totpURL is the otpauth URL an authenticator app adds sec from.
func totpURL(issuer, account, sec string) string {
	return fmt.Sprintf("otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=6&period=30",
		url.PathEscape(issuer), url.PathEscape(account), sec, url.QueryEscape(issuer))
}

// printTOTPEnrollment shows otpauth for adding to an authenticator app: a terminal QR code to
// scan, then the URL for manual entry (also the fallback when the QR can't be rendered).
func printTOTPEnrollment(w io.Writer, otpauth string) {
	fmt.Fprintln(w, "Scan this with your authenticator app:")
	if err := printQR(w, otpauth); err != nil {
		fmt.Fprintf(w, "(could not render the QR code: %v)\n", err)
	}
	fmt.Fprintf(w, "\nOr add it manually:\n%s\n", otpauth)
}

func cmdHashPassword(args []string) error {
	fs := flag.NewFlagSet("hash-password", flag.ContinueOnError)
	memMiB := fs.Uint("memory-mib", defaultArgon2MemMiB, "argon2id memory cost in MiB (raise on a larger host)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := checkArgon2MemMiB(*memMiB); err != nil {
		return err
	}
	pw, err := readSecretTTY("New password: ")
	if err != nil {
		return err
	}
	if len(pw) < minPasswordLen {
		return errors.New("password must be at least 12 characters")
	}
	confirm, err := readSecretTTY("Confirm password: ")
	if err != nil {
		return err
	}
	if pw != confirm {
		return errors.New("passwords do not match")
	}
	hash, err := hashOwnerPassword(pw, *memMiB)
	if err != nil {
		return err
	}
	fmt.Printf("password_hash: %q\n", hash)
	return nil
}

func cmdGenTOTP(args []string) error {
	fs := flag.NewFlagSet("gen-totp", flag.ContinueOnError)
	account := fs.String("account", "operator", "account label for the otpauth URL")
	issuer := fs.String("issuer", "Mooring", "issuer label for the otpauth URL")
	if err := fs.Parse(args); err != nil {
		return err
	}
	sec, err := crypto.GenerateTOTPSecret()
	if err != nil {
		return err
	}
	fmt.Printf("totp_secret: %q\n", sec)
	printTOTPEnrollment(os.Stderr, totpURL(*issuer, *account, sec))
	return nil
}

func cmdVerifyKey(args []string) error {
	fs := flag.NewFlagSet("verify-key", flag.ContinueOnError)
	configPath := fs.String("config", config.DefaultPath, "path to config.yaml")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	cur, prev, err := configKeys(cfg)
	if err != nil {
		return err
	}
	cipher, err := secret.NewCipher(cur, prev)
	if err != nil {
		return err
	}
	db, err := store.Open(filepath.Join(cfg.DataDir, "mooring.db"))
	if err != nil {
		return err
	}
	defer db.Close()

	// verify-key reads the key check and the key-change record and writes neither (only serve does).
	// It exits 0 exactly when serve would start with these keys.
	res, err := checkSentinel(cipher, db)
	if err != nil {
		if errors.Is(err, errKeyMismatch) {
			return fmt.Errorf("%w. %s", err, verifyKeyMismatchHint(prev != nil))
		}
		return err
	}
	rec, err := readKeyChange(db)
	if err != nil {
		return err
	}
	const unfinished = "the key change has not finished: start the service with encryption_key set to the new key and encryption_key_previous to the old key"
	switch {
	case rec != nil && rec.State == keyChangeMoving && keyChangePair(rec, cur, prev):
		fmt.Println("verify-key: " + unfinished + " (the configured keys are the change's two keys).")
	case rec != nil && rec.State == keyChangeMoving:
		return fmt.Errorf("%w: %s; the configured keys are not the change's two keys: %s",
			errKeyChangeUnfinished, strings.TrimPrefix(unfinished, "the key change has not finished: "), keyChangeSides(rec, cur, prev))
	case res == sentinelAbsent:
		fmt.Println("verify-key: this database has no key check yet; the service stores one at its next start")
	case prev != nil && res == sentinelOK && rec != nil && rec.State == keyChangeDone && rec.To == keyFingerprint(cur) && rec.From == keyFingerprint(prev):
		fmt.Println("verify-key: OK — the key change is complete; encryption_key_previous is no longer needed.")
		fmt.Println("Remove it from config.yaml, and keep a copy offline while backups or security-log archives made with it are kept.")
	case prev != nil:
		fmt.Println("verify-key: the key change is not recorded as finished: start the service once with encryption_key_previous set; the start log says when it is complete.")
	default:
		fmt.Println("verify-key: OK — key matches the DB")
	}
	return nil
}

// verifyKeyMismatchHint is what verify-key adds to a key mismatch.
func verifyKeyMismatchHint(hasPrevious bool) string {
	if hasPrevious {
		return "encryption_key_previous does not match it either"
	}
	return "If you changed encryption_key, set encryption_key_previous to the old key and start the service: it moves the data to the new key"
}
