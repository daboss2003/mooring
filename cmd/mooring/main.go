// Command mooring is the single static binary: the admin server and the
// root-of-trust CLI (plan §2, §5.1). Subcommands that read secrets read them
// from /dev/tty, never from argv or the environment.
package main

import (
	"fmt"
	"os"
)

const usage = `mooring — lightweight, security-first self-hosted ops dashboard

Usage:
  mooring <command> [flags]

Server:
  serve            Load config, open the DB, and run the loopback admin server.

Host setup (Linux; the runtime service is unprivileged, so these are admin-run):
  doctor           Check host prerequisites (Caddy, Docker, DNS, caps; --l4 adds
                   nginx+stream) and print the exact fix for anything missing.
  setup            Print a fix plan for the above; --yes applies it (root, apt).

Host config file (/etc/mooring/config.yaml):
  config init      Write a first config.yaml by asking a few questions (root, on a
                   terminal); refuses when the file exists.
  config check     Check config.yaml as serve does at start; exit 0 valid, 78 refused
                   (--quiet prints nothing, --errors-only prints only what is
                   wrong, --json prints the problems as JSON).
  config edit      Edit config.yaml in your editor and install it only when it is
                   valid (root, on a terminal); the previous file is kept.
  config schema    Print the JSON Schema of config.yaml, mooring.yaml or the Host
                   file (config schema [config|mooring|host]).

Dashboard settings (root; config.yaml wins for every key it sets):
  settings list    Every dashboard setting: the value in force, where it comes
                   from, when it applies (--section S); settings get KEY shows one.
  settings set     Store settings (settings set KEY VALUE [KEY VALUE…], VALUE in
                   YAML; several pairs are one version, checked together);
                   settings unset KEY removes one.
  settings export  Print the stored settings as YAML; settings import FILE
                   replaces them with FILE's.
  settings history The stored versions; settings restore ID stores one again.
  settings verify  Check every stored version and the config they make; exit 1
                   when the newest fails its check or the config is refused.
  settings reset   Store an empty version: config.yaml and the defaults only.
  settings adopt   Copy the settings config.yaml sets into the dashboard
                   settings and print the lines to delete (--yes stores them).

Definition file (mooring.yaml — same validation as the dashboard):
  validate         Parse + validate a mooring.yaml through the §5.6/§6.2 chokepoints
                   (read-only, no DB — safe in CI).
  init             Scaffold a mooring.yaml (--slug NAME [--image I] [--port N] [--out F]).
  secret import    Import a .env into an app's encrypted store (§7.9: classify,
                   literal-secret hard stop, by-reference; values from the file).

Deploy logs (root; the last 5 deploys of each app, kept in <data_dir>/deploy-logs):
  deploy-logs      List an app's deploy logs (deploy-logs APP), or print one
                   (deploy-logs APP ID). No database or running service needed.

Disaster recovery:
  restore          Restore Mooring's database from an encrypted backup archive
                   (.mbk). Run with the service stopped; needs the same master key.
  restore-volume   Restore one app volume from its encrypted backup (--backup ID
                   --force). Stop the app's containers first; needs the same key.

Security logs (the encrypted S3 archive):
  security-logs    fetch, decrypt and verify archived security-log segments.

Scoped machine API tokens (§17.1 — minted ONLY here, never from the web):
  token mint       Mint a scoped, CIDR-bound, expiring bearer token (shown once).
  token list       List tokens (id, state, expiry, scopes — never the secret).
  token revoke     Revoke a token by id (rejected at auth immediately).

Root of trust (run over SSH; secrets read from /dev/tty, never argv):
  gen-key          Generate the AES-256-GCM master key (base64).
  hash-password    Produce an argon2id hash for auth.password_hash.
  gen-totp         Generate a TOTP secret (+ a scannable QR code).
  verify-key       Confirm the configured key matches the DB before it corrupts.

Other:
  version          Print version information.
  help             Show this help.

Flags:
  --config PATH    Config file (default /etc/mooring/config.yaml).
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmd := os.Args[1]
	args := os.Args[2:]

	var err error
	switch cmd {
	case "serve":
		err = cmdServe(args)
	case "doctor":
		err = cmdDoctor(args)
	case "setup":
		err = cmdSetup(args)
	case "config":
		err = cmdConfig(args)
	case "validate":
		err = cmdValidate(args)
	case "init":
		err = cmdInit(args)
	case "secret":
		err = cmdSecret(args)
	case "deploy-logs":
		err = cmdDeployLogs(args)
	case "settings":
		err = cmdSettings(args)
	case "token":
		err = cmdToken(args)
	case "restore":
		err = cmdRestore(args)
	case "restore-volume":
		err = cmdRestoreVolume(args)
	case "security-logs":
		err = cmdSecurityLogs(args)
	case "gen-key":
		err = cmdGenKey(args)
	case "hash-password":
		err = cmdHashPassword(args)
	case "gen-totp":
		err = cmdGenTOTP(args)
	case "verify-key":
		err = cmdVerifyKey(args)
	case "version":
		fmt.Println(versionString())
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "mooring: unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if code := exitStatus(cmd, err, os.Stderr); code != 0 {
		os.Exit(code)
	}
}
