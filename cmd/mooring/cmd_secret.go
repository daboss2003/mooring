package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"

	"github.com/daboss2003/mooring/internal/audit"
	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/envimport"
	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/gitstore"
	"github.com/daboss2003/mooring/internal/store"
	"github.com/daboss2003/mooring/internal/web"
)

var slugRe = regexp.MustCompile(`^[a-z][a-z0-9-]{1,30}$`)

// secretImportChangeHook, when set (tests only), runs inside the import's transaction, once the store has
// read the app's environment and before the import is saved.
var secretImportChangeHook func()

// cmdSecret is the SSH-only secret/env surface (values never on argv).
func cmdSecret(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: mooring secret import --slug <slug> --from <.env>")
	}
	switch args[0] {
	case "import":
		return cmdSecretImport(args[1:])
	default:
		return fmt.Errorf("unknown secret subcommand %q (try: import)", args[0])
	}
}

// cmdSecretImport runs the §7.9 env import-and-own: parse + classify + the literal
// HARD STOP, diff against the store, and ingest by-reference (the uploaded file is
// never the live file). A live-secret rotation / secret→plain downgrade needs an
// explicit --confirm-rotations (a higher-friction, separate confirm).
func cmdSecretImport(args []string) error {
	fs := flag.NewFlagSet("secret import", flag.ContinueOnError)
	configPath := fs.String("config", config.DefaultPath, "path to config.yaml")
	slug := fs.String("slug", "", "app slug to import into")
	from := fs.String("from", "", "path to the .env to import (values read from the file, never argv)")
	confirmRot := fs.Bool("confirm-rotations", false, "also apply live-secret rotations / secret→plain downgrades")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *slug == "" || *from == "" {
		return fmt.Errorf("usage: mooring secret import --slug <slug> --from <.env> [--confirm-rotations]")
	}
	if !slugRe.MatchString(*slug) {
		return fmt.Errorf("slug must match [a-z][a-z0-9-]{1,30} (got %q)", *slug)
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	db, err := store.Open(filepath.Join(cfg.DataDir, "mooring.db"))
	if err != nil {
		return err
	}
	defer db.Close()
	if err := checkKeyForSecretWrite(cfg, db); err != nil {
		return err
	}
	cipher, err := openCipher(cfg)
	if err != nil {
		return err
	}

	raw, err := os.ReadFile(*from)
	if err != nil {
		return fmt.Errorf("read %s: %w", *from, err)
	}
	entries, err := envimport.Parse(raw) // parse + hygiene + classify (biased secret)
	if err != nil {
		return err
	}
	if err := envimport.ValidateForIngest(entries); err != nil {
		return err // the override-proof literal-secret HARD STOP
	}

	// The diff and the merge are worked out from the environment as the save reads it, in the save's own
	// transaction (envstore.Update): a change the server saved after an earlier read (a deploy minting its
	// generate: secrets, the Env page) is never overwritten. Pure computation only: the transaction holds
	// the database while it runs; what it found is printed after it.
	var (
		d       envimport.DiffResult
		applied int
		ran     bool
	)
	es := envstore.New(db, cipher)
	es.SetKeepVersions(web.EnvKeepVersions(gitstore.New(db, cipher))) // a preview keeps fewer versions, as in the service
	_, err = es.Update(context.Background(), *slug, "cli:secret-import", func(cur []envstore.Entry) ([]envstore.Entry, bool) {
		if secretImportChangeHook != nil {
			secretImportChangeHook()
		}
		ran = true
		curMap := map[string]envimport.Current{}
		for _, e := range cur {
			curMap[e.Key] = envimport.Current{Value: e.Value.Reveal(), Secret: e.Secret}
		}
		d = envimport.Diff(curMap, entries)
		rotating := map[string]bool{}
		for _, k := range d.Rotations {
			rotating[k] = true
		}
		// Merge: start from current, apply imports — but skip rotations unless confirmed.
		merged := map[string]envstore.Entry{}
		for _, e := range cur {
			merged[e.Key] = e
		}
		for _, e := range entries {
			if rotating[e.Key] && !*confirmRot {
				continue // held back for the separate rotation confirm
			}
			merged[e.Key] = envstore.Entry{Key: e.Key, Value: e.Value, Secret: e.Secret}
			applied++
		}
		out := make([]envstore.Entry, 0, len(merged))
		for _, e := range merged {
			out = append(out, e)
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
		return out, true
	})
	if !ran {
		return err // the environment couldn't be read (*envstore.ReadError) or no transaction begun: nothing saved, nothing audited, as before
	}
	if d.NeedsRotationConfirm() && !*confirmRot {
		fmt.Printf("import would rotate/downgrade these live secrets: %v\n", d.Rotations)
		fmt.Println("re-run with --confirm-rotations to apply them (other changes are still applied below)")
	}
	// Counts only: neither values nor key names go in the audit row.
	ev := audit.Event{Action: "secret_import", Target: *slug, Outcome: audit.OK,
		Detail: fmt.Sprintf("%d added, %d changed, %d unchanged, %d applied",
			len(d.Added), len(d.Changed), len(d.Unchanged), applied)}
	if n := len(d.Rotations); n > 0 {
		if *confirmRot {
			ev.Detail += fmt.Sprintf("; %d rotations confirmed", n)
		} else {
			ev.Detail += fmt.Sprintf("; %d rotations held back", n)
		}
	}
	if err != nil {
		ev.Outcome, ev.Detail = audit.Error, "store failed"
		cliAudit(db, ev)
		return err
	}
	cliAudit(db, ev)

	fmt.Printf("imported into %q: %d added, %d changed, %d unchanged (%d applied)\n",
		*slug, len(d.Added), len(d.Changed), len(d.Unchanged), applied)
	fmt.Println("the live .env re-renders from the encrypted store on the next deploy; the imported file is not the live file")
	return nil
}
