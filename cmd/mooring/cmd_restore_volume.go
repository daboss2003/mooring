package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/daboss2003/mooring/internal/appbackup"
	"github.com/daboss2003/mooring/internal/backup"
	"github.com/daboss2003/mooring/internal/backupstore"
	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/store"
)

// cmdRestoreVolume restores a single app DATA VOLUME from a catalogued, encrypted volume
// snapshot. Like the DB restore it is deliberately a CLI step (not a one-click dashboard
// button): it OVERWRITES the volume's contents, so it must run with the app's containers
// stopped, and it needs the same master key the backup was made with. The archive is
// decrypted (AES-256-GCM — a wrong key or a tampered/corrupt file fails before anything is
// written), gunzipped, and extracted into the volume via a throwaway `docker run -i --rm`
// sidecar.
func cmdRestoreVolume(args []string) error {
	return restoreVolumeRun(context.Background(), args, os.Stdout)
}

// restoreVolumeInto writes a verified snapshot into a docker volume (swapped in tests).
var restoreVolumeInto = appbackup.RestoreVolume

func restoreVolumeRun(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("restore-volume", flag.ContinueOnError)
	configPath := fs.String("config", config.DefaultPath, "path to config.yaml")
	backupID := fs.String("backup", "", "catalogued backup id (from the Backups page) to restore")
	volume := fs.String("volume", "", "override the target docker volume (defaults to the backup's recorded volume)")
	force := fs.Bool("force", false, "confirm the restore (it OVERWRITES the volume's contents)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *backupID == "" {
		return fmt.Errorf("usage: mooring restore-volume --backup <id> --force  (stop the app's containers first)")
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	keys, err := restoreKeys(cfg)
	if err != nil {
		return err
	}

	db, err := store.Open(filepath.Join(cfg.DataDir, "mooring.db"))
	if err != nil {
		return err
	}
	defer db.Close()
	live := readLiveKeyState(db)
	if err := leakedKeyRefusal(cfg, live.ks, keys.cur, keys.prev); err != nil {
		return fmt.Errorf("%w (the volume was NOT touched); %s", err, restoreLeakedHintFor(cfg, live.ks, keys))
	}

	cat := backupstore.New(db, filepath.Join(cfg.DataDir, "backups"), keys.cur)
	rec, ok, err := cat.Get(ctx, *backupID)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("no backup with id %q in the catalog", *backupID)
	}
	if rec.Kind != "volume" {
		return fmt.Errorf("backup %q is a %q backup, not a volume snapshot; only volume restore is supported here", *backupID, rec.Kind)
	}
	target := rec.Target
	if *volume != "" {
		target = *volume
	}
	if target == "" {
		return fmt.Errorf("backup %q has no recorded volume; pass --volume", *backupID)
	}

	if !*force {
		return fmt.Errorf("this OVERWRITES the contents of docker volume %q (app %q) with snapshot %s.\n"+
			"Stop the app's containers first, then re-run with --force", target, rec.Project, *backupID)
	}

	archive := cat.FilePath(rec)
	// The key that opens the backup's first chunk: encryption_key, else encryption_key_previous.
	// RestoreVolume then decrypts and checks the whole file with it before the volume is written.
	key, usedPrev, err := keys.pick(archive)
	if errors.Is(err, backup.ErrCorrupt) {
		return fmt.Errorf("the volume was NOT touched: %w", keys.decryptFailure(err))
	}
	if err != nil {
		return err
	}
	if usedPrev {
		fmt.Fprintln(stdout, madeWithPreviousNote)
		warnLeakedBackup(stdout, cfg, keys.prev, live)
	}
	f, err := os.Open(archive) // #nosec G304 -- FilePath keeps only the base name of the catalog's file: always inside the backups directory
	if err != nil {
		return fmt.Errorf("open archive: %w", err)
	}
	defer f.Close()

	// A standalone CLI restore: its own one-docker-child semaphore, write plane armed (the
	// operator ran this deliberately on the box). The sidecar mounts only the target volume.
	// A standalone CLI restore holds its OWN fresh one-docker-child semaphore (no serve is
	// sharing it), so RunStreamStdinHeld is correct. *dockerexec.Runner satisfies StdinRunner.
	runner := dockerexec.NewRunner(dockerexec.NewSemaphore(), true, "")
	fmt.Fprintf(stdout, "restoring volume %q (app %q) from backup %s …\n", target, rec.Project, *backupID)
	tmpDir := filepath.Join(cfg.DataDir, "backups") // 0700; holds the verified plaintext transiently
	image := restoreHelperImage(ctx, *configPath, cfg, stdout)
	if err := restoreVolumeInto(ctx, runner, target, image, key, f, tmpDir, func(line string) {
		fmt.Fprintln(stdout, "  "+line)
	}); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "restored volume %q. Start the app again from the dashboard.\n", target)
	return nil
}

// restoreHelperImage is backups.helper_image of the effective config (config.yaml with the dashboard
// settings, read without writing to the database), so an image set in the dashboard is used. When the
// settings can't be read or applied it is file's (config.yaml alone, or the default), and one line on w
// says so.
func restoreHelperImage(ctx context.Context, path string, file *config.Config, w io.Writer) string {
	cfg, _, st, _, err := loadEffectiveReadOnly(ctx, path)
	var why string
	switch {
	case st.ReadErr != nil:
		why = "the dashboard settings can't be read (" + errorLine(st.ReadErr) + ")"
	case st.Tampered && st.Leaked && st.Version != nil:
		why = settingsLeakedText(st.Version.ID) + " (" + settingsLeakedAcceptWhen(st.Version.ID, st.Unfinished) + ")"
	case st.Tampered:
		why = "the newest stored dashboard settings fail their integrity check (" + settingsVerifyCommand + ")"
	case err != nil || cfg == nil:
		why = "config.yaml with the dashboard settings is not valid (" + checkCommand + ")"
	default:
		return cfg.BackupHelperImage()
	}
	image := file.BackupHelperImage()
	fmt.Fprintf(w, "note: %s; using backups.helper_image from config.yaml alone: %s\n", why, image)
	return image
}
