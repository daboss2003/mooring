package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/daboss2003/mooring/internal/backup"
	"github.com/daboss2003/mooring/internal/backupsched"
	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/hostmon"
	"github.com/daboss2003/mooring/internal/s3"
	"github.com/daboss2003/mooring/internal/store"
)

// restoreBucket is the S3 subset `restore --from-s3` needs (*s3.Client).
type restoreBucket interface {
	backupsched.StateLister
	Get(ctx context.Context, key string) (io.ReadCloser, int64, error)
}

// restoreBucketFor builds the backups.s3 client (swapped in tests).
var restoreBucketFor = func(sc *config.BackupS3) (restoreBucket, error) {
	c, err := s3ClientFor(sc)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// restoreDiskFree reports the free bytes on a path's filesystem (swapped in tests).
var restoreDiskFree = hostmon.DiskFree

// maxStateDownload bounds a --from-s3 download: state backups are uploaded with one PUT, which S3
// caps at 5 GiB.
const maxStateDownload = 5 << 30

// humanSize formats n bytes as "46.0 MiB".
func humanSize(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// cmdRestore restores Mooring's database from an encrypted .mbk backup archive, a local file
// (--from) or a daily Mooring-state backup in backups.s3 (--from-s3). It is deliberately a CLI step
// (not a dashboard button): it REPLACES the live database, so it must run with the service
// stopped, and it needs the same master key the backup was made with. The archive is decrypted,
// validated by opening it (which also runs migrations + refuses a downgrade from a newer binary),
// and only then swapped in — the previous DB is kept aside as mooring.db.pre-restore-<ts>.
func cmdRestore(args []string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return restoreRun(ctx, args, os.Stdout)
}

func restoreRun(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	configPath := fs.String("config", config.DefaultPath, "path to config.yaml")
	from := fs.String("from", "", "path to the .mbk backup archive")
	fromS3 := fs.String("from-s3", "", "a daily Mooring-state backup in backups.s3: latest, list, or a name from the list (its start is enough)")
	force := fs.Bool("force", false, "confirm the restore (it replaces the current database)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if (*from == "") == (*fromS3 == "") {
		return errors.New("usage: mooring restore --from <archive.mbk> --force, or mooring restore --from-s3 latest|list|<name> --force")
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	keys, err := restoreKeys(cfg)
	if err != nil {
		return err
	}
	// What the live database records about the keys (read-only, before anything is downloaded, written
	// or replaced): the keys declared leaked are copied into the restored database.
	live := readLiveKeyStateFile(ctx, filepath.Join(cfg.DataDir, "mooring.db"))
	if err := leakedKeyRefusal(cfg, live.ks, keys.cur, keys.prev); err != nil {
		return fmt.Errorf("%w (nothing was restored); %s", err, restoreLeakedHintFor(cfg, live.ks, keys))
	}

	archive, source := *from, *from
	if *fromS3 != "" {
		path, src, err := fetchStateBackup(ctx, cfg, *fromS3, stdout)
		if err != nil || path == "" { // path "" = list printed
			return err
		}
		defer os.Remove(path)
		archive, source = path, src
	}
	return restoreDB(ctx, cfg, keys, live, archive, source, *force, stdout)
}

// The hints of restore's and restore-volume's refusal of an encryption_key declared leaked: serve's hints
// (leakedKeyRefusalFor) in their words. restoreLeakedKeyHint is leakedKeyHint's; restoreLeakedKeyBackHint is
// leakedKeyBackHint's, for going back after the live database's last change, completed, went to
// encryption_key_previous; restoreKeyChangeLeakHint is keyChangeLeakHint's, for going back from the live
// database's unfinished change from the leaked key. restoreLeakedKeyFromHint is restore's own, for the
// leaked key the live database's last change, completed, went from, with another encryption_key_previous
// or none: the live database is under that change's new key.
const (
	restoreLeakedKeyHint     = "put a new key in encryption_key (sudo mooring gen-key) and the leaked key in encryption_key_previous, then run this command again"
	restoreLeakedKeyBackHint = "encryption_key_previous is the key the live database uses now: set encryption_key to it and remove encryption_key_previous " +
		"(to restore a backup made with the leaked key, put the leaked key in encryption_key_previous instead), then run this command again"
	restoreKeyChangeLeakHint = "encryption_key is the leaked old key of the live database's unfinished key change: set encryption_key to the change's new key and encryption_key_previous to the leaked key, then run this command again"
	restoreLeakedKeyFromHint = "encryption_key is the leaked key the live database's last key change moved away from: set encryption_key to the key the live database uses now (the new key of that change); " +
		"to restore a backup made with the leaked key, also put the leaked key in encryption_key_previous, otherwise remove encryption_key_previous; then run this command again"
)

// restoreLeakedHintFor is the hint of restore's and restore-volume's refusal of keys, cfg's keys, on a live
// database that records ks: the one of serve's hints that applies (leakedKeyRefusalFor), in their words,
// or restoreLeakedKeyFromHint when the live database's last change, completed, went from encryption_key
// (serve's key check refuses such keys before its leaked-key hint: the database is under another key).
func restoreLeakedHintFor(cfg *config.Config, ks keyState, keys archiveKeys) string {
	switch hint, _ := leakedKeyRefusalFor(cfg, ks, keys.cur, keys.prev); {
	case hint == leakedKeyBackHint:
		return restoreLeakedKeyBackHint
	case hint == keyChangeLeakHint:
		return restoreKeyChangeLeakHint
	case ks.rec.done() && ks.rec.From == keyFingerprint(keys.cur):
		return restoreLeakedKeyFromHint
	}
	return restoreLeakedKeyHint
}

// liveKeyState is what the live database records about the keys declared leaked, as restore reads it:
// the key-change record and the list are read separately, so one that can't be read leaves the other.
type liveKeyState struct {
	ks      keyState // what could be read: no record, or an empty list, in place of the part that can't be
	recErr  error    // the key-change record can't be read
	listErr error    // the list of keys declared leaked can't be read
}

// Names of the parts of what the live database records about keys declared leaked, in restore's lines.
const (
	leakedRecordPart = "key-change record"
	leakedListPart   = "list of keys declared leaked"
)

// readLiveKeyStateFile reads the record and the list of the live database at dbPath separately,
// read-only. A database that doesn't exist records nothing.
func readLiveKeyStateFile(ctx context.Context, dbPath string) liveKeyState {
	var l liveKeyState
	l.ks.rec, l.recErr = readKeyChangeFile(ctx, dbPath)
	if l.ks.leaked, l.listErr = readLeakedKeysFile(ctx, dbPath); l.listErr != nil {
		l.ks.leaked = leakedKeys{}
	}
	return l
}

// readLiveKeyState is readLiveKeyStateFile on the live database db has open.
func readLiveKeyState(db *store.DB) liveKeyState {
	var l liveKeyState
	l.ks.rec, l.recErr = readKeyChange(db)
	if l.ks.leaked, l.listErr = readLeakedKeys(db); l.listErr != nil {
		l.ks.leaked = leakedKeys{}
	}
	return l
}

// unreadable names the parts that can't be read ("" when both were read), and why.
func (l liveKeyState) unreadable() (parts string, why error) {
	switch {
	case l.recErr != nil && l.listErr != nil:
		return leakedRecordPart + " and its " + leakedListPart, errors.Join(l.recErr, l.listErr)
	case l.recErr != nil:
		return leakedRecordPart, l.recErr
	case l.listErr != nil:
		return leakedListPart, l.listErr
	}
	return "", nil
}

// archiveKeys are the keys a backup is tried with: encryption_key, then encryption_key_previous
// (prev nil when it is not set).
type archiveKeys struct{ cur, prev []byte }

// restoreKeys decodes cfg's encryption_key and encryption_key_previous.
func restoreKeys(cfg *config.Config) (archiveKeys, error) {
	var k archiveKeys
	var err error
	if k.cur, err = config.DecodeKey(cfg.EncryptionKey); err != nil {
		return k, fmt.Errorf("decode master key: %w", err)
	}
	if cfg.EncryptionKeyPrevious != "" {
		if k.prev, err = config.DecodeKey(cfg.EncryptionKeyPrevious); err != nil {
			return k, fmt.Errorf("decode encryption_key_previous: %w", err)
		}
	}
	return k, nil
}

// errKeyOpens stops a probe decrypt at the first chunk: the key opened it.
var errKeyOpens = errors.New("the key opens the backup")

// firstChunkProbe is the decrypt output of a probe: it takes nothing, so a probe writes nowhere.
type firstChunkProbe struct{}

func (firstChunkProbe) Write([]byte) (int, error) { return 0, errKeyOpens }

// pick returns the key the backup at path was made with: encryption_key, else encryption_key_previous
// (usedPrev). Each key is tried on the backup's first chunk, read from the start of the file; nothing
// is written. backup.ErrCorrupt when neither key opens it (a wrong key, or a damaged file).
func (k archiveKeys) pick(path string) (key []byte, usedPrev bool, err error) {
	for i, key := range [][]byte{k.cur, k.prev} {
		if key == nil {
			continue
		}
		f, err := os.Open(path) // #nosec G304 -- the backup the operator names (--from, a catalogued backup) or the one restore downloaded; only read
		if err != nil {
			return nil, false, fmt.Errorf("open archive: %w", err)
		}
		err = backup.Decrypt(firstChunkProbe{}, f, key)
		_ = f.Close() // read-only: nothing to lose
		switch {
		case err == nil, errors.Is(err, errKeyOpens):
			return key, i == 1, nil
		case !errors.Is(err, backup.ErrCorrupt):
			return nil, false, fmt.Errorf("read archive: %w", err)
		}
	}
	return nil, false, backup.ErrCorrupt
}

// decryptFailure is the error of a backup that does not decrypt.
func (k archiveKeys) decryptFailure(err error) error {
	if k.prev != nil {
		return fmt.Errorf("decrypt archive (made with neither encryption_key nor encryption_key_previous, or corrupt/tampered backup): %w", err)
	}
	return fmt.Errorf("decrypt archive (wrong master key, or corrupt/tampered backup): %w", err)
}

// madeWithPreviousNote is printed when a backup was made with encryption_key_previous.
const madeWithPreviousNote = "the backup was made with encryption_key_previous; decrypted with it"

// Printed after madeWithPreviousNote when encryption_key_previous is declared leaked (leakedBackupWarning),
// and when it is not and part of what the live database records about keys declared leaked can't be read
// (leakedCheckFailedNote starts the line). leakedNotCopiedWarning starts `restore`'s line naming the parts
// of the live database it could not read, so the database it installs does not get them;
// leakedFlagAdvice follows it when neither config.yaml nor what was read declares encryption_key_previous
// leaked.
const (
	leakedBackupWarning    = "warning: encryption_key_previous is declared leaked, and this backup was made with it: whoever had the key could have made or changed the backup, so what it holds may be forged"
	leakedCheckFailedNote  = "note: could not check whether encryption_key_previous is declared leaked"
	leakedNotCopiedWarning = "warning: the restored database may not get every key declared leaked on the live database"
	leakedFlagAdvice       = "if encryption_key_previous is a key that has leaked, set encryption_key_previous_leaked: true in config.yaml before you start the service"
)

// leakedKeptLine starts the line `restore` prints when the restored database got keys declared leaked
// that its own list did not have.
const leakedKeptLine = "the restored database keeps the keys declared leaked on the live database"

// warnLeakedBackup runs for a backup that opened only with encryption_key_previous (prev). When that key
// is declared leaked, by config.yaml or by what can be read of the live database (live), it prints
// leakedBackupWarning on w; the restore goes on. When it is not, a part of the live database that can't be
// read is said on w.
//
// Intentional: a warning, not a refusal (owner decision): the backup may be the only copy there is, and
// the operator is the one who can tell whether it was made before the leak.
func warnLeakedBackup(w io.Writer, cfg *config.Config, prev []byte, live liveKeyState) {
	if previousLeaked(cfg, live.ks, prev) {
		fmt.Fprintln(w, leakedBackupWarning)
		return
	}
	if parts, why := live.unreadable(); parts != "" {
		fmt.Fprintf(w, "%s (the live database's %s can't be read: %s); if it is, what the backup holds may be forged\n",
			leakedCheckFailedNote, parts, errorLine(why))
	}
}

// copyLeakedKeys stores in db, the restored database, the keys declared leaked on the live database (its
// list, and the old key of its key-change record when that change was after a leak) together with db's
// own list, in one statement. added: how many of them db did not list. An error wrapping
// errLeakedKeyCurrent when db's own list declares encryption_key (cur) leaked: its start would be refused.
func copyLeakedKeys(db *store.DB, live keyState, cur []byte) (added int, err error) {
	own := leakedKeys{}
	var v string
	switch err := db.QueryRow(`SELECT value FROM settings WHERE key = ?`, leakedKeysSetting).Scan(&v); {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return 0, fmt.Errorf("reading the backup's list of keys declared leaked: %w", err)
	default:
		if own, err = parseLeakedKeys(v); err != nil {
			return 0, fmt.Errorf("in the backup: %w", err)
		}
	}
	if own[keyFingerprint(cur)] {
		return 0, fmt.Errorf("in the backup: %w", errLeakedKeyCurrent)
	}
	all := leakedKeys{}
	for fp := range own {
		all[fp] = true
	}
	for fp := range live.leaked {
		all[fp] = true
	}
	if live.rec != nil && live.rec.Leaked {
		all[live.rec.From] = true
	}
	if len(all) == len(own) {
		return 0, nil
	}
	if _, err := db.Exec(upsertSetting, leakedKeysSetting, all.encode()); err != nil {
		return 0, fmt.Errorf("the list of keys declared leaked can't be written into the restored database: %w", err)
	}
	return len(all) - len(own), nil
}

// fetchStateBackup downloads the state backup which names ("latest", or a name from the list or
// the start of one) from backups.s3 into a 0600 temp file in the data dir, and returns its path and
// s3:// address. For "list" it prints the backups, newest first, and returns "".
func fetchStateBackup(ctx context.Context, cfg *config.Config, which string, stdout io.Writer) (string, string, error) {
	sc := cfg.Backups.S3
	if sc == nil {
		return "", "", errors.New("--from-s3 needs backups.s3 in config.yaml (the bucket the daily Mooring-state backups are uploaded to)")
	}
	if p := sc.Problems("backups.s3"); len(p) > 0 {
		return "", "", fmt.Errorf("backups.s3 is incomplete: %s", strings.Join(p, "; "))
	}
	b, err := restoreBucketFor(sc)
	if err != nil {
		return "", "", fmt.Errorf("backups.s3: %w", err)
	}
	// A failed request is reported as s3.Explain's sentence and hint, not the provider's answer.
	target := s3.Target{Bucket: sc.Bucket, Region: sc.Region, Endpoint: sc.Endpoint, Insecure: sc.Insecure}
	where := "s3://" + sc.Bucket + "/" + sc.Prefix + backupsched.StateDir
	objs, err := backupsched.StateBackups(ctx, b, sc.Prefix)
	if err != nil {
		return "", "", explainS3("listing "+where, err, target)
	}
	if len(objs) == 0 {
		return "", "", fmt.Errorf("no Mooring-state backups in %s", where)
	}
	if which == "list" {
		for _, o := range objs {
			name := backupsched.StateName(sc.Prefix, o)
			when := name
			if t, terr := time.Parse("20060102T150405Z", name[:16]); terr == nil { // the layout's UTC time
				when = t.Format("2006-01-02 15:04:05 UTC")
			}
			fmt.Fprintf(stdout, "%s  %s  %s\n", name, when, humanSize(o.Size))
		}
		return "", "", nil
	}
	pick, err := pickStateBackup(objs, sc.Prefix, which)
	if err != nil {
		return "", "", err
	}
	src := "s3://" + sc.Bucket + "/" + pick.Key

	// The download and the decrypted copy both land in the data dir.
	// Intentional: when free space can't be read, the restore goes ahead; a full disk then fails the
	// download or the decrypt, which removes its temp files and replaces nothing.
	// #nosec G115 -- pick.Size is the listed size of a state backup (one PUT: 5 GiB at most) and free a
	// statfs count; whatever this pre-check makes of a nonsense listed size, the download stays capped
	// at maxStateDownload.
	if free, ferr := restoreDiskFree(cfg.DataDir); ferr == nil && uint64(2*pick.Size) > free {
		return "", "", fmt.Errorf("not enough free space in %s: restoring %s (%s) needs about %s for the download and the decrypted database, %s free",
			cfg.DataDir, src, humanSize(pick.Size), humanSize(2*pick.Size), humanSize(int64(free)))
	}

	rc, _, err := b.Get(ctx, pick.Key)
	if err != nil {
		return "", "", explainS3("downloading "+src, err, target)
	}
	defer rc.Close()
	// The data dir rather than /tmp: it holds the database already, so it has the room, and it's
	// owner-only. The archive is still encrypted here; the temp file is 0600.
	f, err := os.CreateTemp(cfg.DataDir, ".restore-s3-*.mbk")
	if err != nil {
		return "", "", err
	}
	n, err := io.Copy(f, io.LimitReader(rc, maxStateDownload+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && n > maxStateDownload {
		err = fmt.Errorf("larger than %d bytes", int64(maxStateDownload))
	}
	if err != nil {
		_ = os.Remove(f.Name()) // best effort: the download error is the one reported
		return "", "", fmt.Errorf("downloading %s: %w", src, err)
	}
	fmt.Fprintf(stdout, "downloaded %s (%d bytes)\n", src, n)
	return f.Name(), src, nil
}

// pickStateBackup is the backup which names: "latest", or the one whose name starts with which.
func pickStateBackup(objs []s3.Object, prefix, which string) (s3.Object, error) {
	if which == "latest" {
		return objs[0], nil // newest first
	}
	var m []s3.Object
	for _, o := range objs {
		if strings.HasPrefix(backupsched.StateName(prefix, o), which) {
			m = append(m, o)
		}
	}
	switch len(m) {
	case 1:
		return m[0], nil
	case 0:
		return s3.Object{}, fmt.Errorf("no Mooring-state backup named %q (see: mooring restore --from-s3 list)", which)
	default:
		return s3.Object{}, fmt.Errorf("%q matches %d backups; give more of the name (see: mooring restore --from-s3 list)", which, len(m))
	}
}

// restoreDB decrypts archive, checks it is a compatible Mooring database, gives it the keys declared
// leaked on the live database (live, what could be read of it before), and (with force) swaps it in for
// the live one. source is how the archive is named in the output.
func restoreDB(ctx context.Context, cfg *config.Config, keys archiveKeys, live liveKeyState, archive, source string, force bool, stdout io.Writer) error {
	dbPath := filepath.Join(cfg.DataDir, "mooring.db")
	tmp := dbPath + ".restore-tmp"

	// 1. Decrypt the archive to a temp file, with the key that opens its first chunk.
	key, usedPrev, err := keys.pick(archive)
	if errors.Is(err, backup.ErrCorrupt) {
		return keys.decryptFailure(err)
	}
	if err != nil {
		return err
	}
	if usedPrev {
		fmt.Fprintln(stdout, madeWithPreviousNote)
		warnLeakedBackup(stdout, cfg, keys.prev, live)
	}
	if parts, _ := live.unreadable(); parts != "" {
		// Intentional: the restore goes on, with what could be read. It is how a database that can't be
		// read is replaced; the live one is kept aside (mooring.db.pre-restore-*) as it is.
		line := leakedNotCopiedWarning + ": its " + parts + " can't be read"
		// Without encryption_key_previous there is no key for the flag to declare.
		if keys.prev != nil && !previousLeaked(cfg, live.ks, keys.prev) {
			line += "; " + leakedFlagAdvice
		}
		fmt.Fprintln(stdout, line)
	}
	enc, err := os.Open(archive) // #nosec G304 -- the archive the operator names with --from, or the one this command downloaded; it is only read and decrypted
	if err != nil {
		return fmt.Errorf("open archive: %w", err)
	}
	defer enc.Close()
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- a fixed name next to the database in the configured data dir
	if err != nil {
		return err
	}
	// The removals on the way out below are best effort: the error returned is the one that matters,
	// and a leftover temp file is replaced (O_TRUNC) by the next restore.
	if err := backup.Decrypt(out, enc, key); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return keys.decryptFailure(err)
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}

	// 2a. Reject anything that isn't actually a Mooring database (a blank or foreign
	// SQLite file must NEVER be installed over the live DB — store.Open alone would
	// happily migrate a fresh/empty file, so check the real schema first, read-only).
	if _, err := store.Inspect(tmp); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("the archive is not a valid mooring backup: %w", err)
	}
	// 2b. Open it too (also runs migrations + refuses a downgrade from a newer binary).
	vdb, err := store.Open(tmp)
	if err != nil {
		_ = os.Remove(tmp)
		_ = os.Remove(tmp + "-wal")
		_ = os.Remove(tmp + "-shm")
		return fmt.Errorf("the archive is not a valid/compatible mooring database: %w", err)
	}
	// 2c. The keys declared leaked on the live database stay declared leaked in the restored one.
	added, err := copyLeakedKeys(vdb, live.ks, keys.cur)
	// Intentional: the close is checked only after a write. Opened for the checks above, the file is
	// opened and migrated again at start; a failed close of a database it wrote to may have lost that write.
	if cerr := vdb.Close(); err == nil && added > 0 && cerr != nil {
		err = fmt.Errorf("the list of keys declared leaked can't be written into the restored database: %w", cerr)
	}
	_ = os.Remove(tmp + "-wal")
	_ = os.Remove(tmp + "-shm")
	if err != nil {
		_ = os.Remove(tmp)
		if errors.Is(err, errLeakedKeyCurrent) {
			return fmt.Errorf("%w (nothing was replaced); %s", err, restoreLeakedKeyHint)
		}
		return fmt.Errorf("%w; nothing was replaced", err)
	}

	if !force {
		_ = os.Remove(tmp)
		return fmt.Errorf("this REPLACES the current database at %s. Stop the service first, then re-run with --force", dbPath)
	}

	// 3. Swap: keep the current DB aside, clear its stale side files, move in the new one.
	if _, statErr := os.Stat(dbPath); statErr == nil {
		aside := fmt.Sprintf("%s.pre-restore-%d", dbPath, time.Now().Unix())
		if err := os.Rename(dbPath, aside); err != nil {
			_ = os.Remove(tmp)
			return fmt.Errorf("set current db aside: %w", err)
		}
		fmt.Fprintf(stdout, "previous database kept at %s\n", aside)
	}
	// Intentional: errors ignored. Mostly there is no such file (the stopped service's SQLite removed
	// them); one that is there and can't be removed means the directory can't be written, and then
	// the rename below fails too.
	_ = os.Remove(dbPath + "-wal")
	_ = os.Remove(dbPath + "-shm")
	if err := os.Rename(tmp, dbPath); err != nil {
		return fmt.Errorf("install restored db: %w", err)
	}

	if added > 0 {
		fmt.Fprintf(stdout, "%s (%d not in the backup's list)\n", leakedKeptLine, added)
	}
	fmt.Fprintf(stdout, "restored %s from %s\nstart Mooring again: systemctl start mooring\n", dbPath, source)
	return nil
}
