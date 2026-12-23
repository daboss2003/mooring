package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/deploylog"
)

const deployLogsUsage = "usage: mooring deploy-logs <app> [<id>] [--config PATH]"

// cmdDeployLogs is `mooring deploy-logs <app> [<id>]`: the app's saved deploy logs, read from
// <data_dir>/deploy-logs (docs/cli.md). It reads config.yaml for data_dir only: no database, no
// running service. A log printed to a terminal has its control characters written as '?'; to a pipe or
// a file, its bytes as they are.
func cmdDeployLogs(args []string) error { return deployLogsRun(args, os.Stdout, os.Stderr) }

func deployLogsRun(args []string, stdout, stderr io.Writer) error {
	fl := flag.NewFlagSet("deploy-logs", flag.ContinueOnError)
	fl.SetOutput(stderr)
	fl.Usage = func() { fmt.Fprintln(stderr, deployLogsUsage) }
	configPath := fl.String("config", config.DefaultPath, "path to config.yaml")
	pos, err := secLogsParse(fl, args)
	if err != nil {
		return &exitError{code: 2, err: err, printed: true} // flag printed it, and the usage
	}
	if len(pos) == 0 || len(pos) > 2 {
		return usageError("%s", deployLogsUsage)
	}
	app := pos[0]
	if !deploylog.ValidApp(app) {
		return usageError("%q is not an app name (an app's slug matches ^[a-z][a-z0-9-]{1,30}$)", app)
	}
	var id int64
	if len(pos) == 2 {
		if id = deployLogID(pos[1]); id == 0 {
			return usageError("%q is not a deploy log id: an id is a whole number from 1 up, as mooring deploy-logs %s lists them", pos[1], app)
		}
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		return deployLogsErr(err)
	}
	st := deploylog.NewStore(filepath.Join(cfg.DataDir, "deploy-logs"))
	if id == 0 {
		return deployLogsList(st, app, stdout)
	}
	return deployLogsPrint(st, app, id, stdout)
}

// deployLogID is s as a log id (digits only, 1 or more), or 0 when it is not one.
func deployLogID(s string) int64 {
	if s == "" || strings.Trim(s, "0123456789") != "" {
		return 0
	}
	id, err := strconv.ParseInt(s, 10, 64)
	if err != nil || id <= 0 {
		return 0
	}
	return id
}

// deployLogsErr adds the hint for a file this user may not read: config.yaml (root:mooring 0640), or
// the deploy-log folders (the mooring user's, 0700).
func deployLogsErr(err error) error {
	if errors.Is(err, fs.ErrPermission) || errors.Is(err, config.ErrOtherGroup) {
		return fmt.Errorf("%w (run it with sudo)", err)
	}
	return err
}

func deployLogsList(st *deploylog.Store, app string, stdout io.Writer) error {
	logs, err := st.List(app)
	if err != nil {
		return deployLogsErr(err)
	}
	if len(logs) == 0 {
		fmt.Fprintf(stdout, "no deploy logs for %s\n", app)
		return nil
	}
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSTARTED\tTRIGGER\tBY\tCOMMIT\tRESULT\tDURATION\tSIZE")
	for _, m := range logs { // newest first, as List returns them
		started := ""
		if !m.Started.IsZero() {
			started = m.Started.UTC().Format("2006-01-02 15:04:05") + " UTC"
		}
		commit := m.Commit
		if len(commit) > 12 {
			commit = commit[:12]
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", m.ID, deployLogsCell(started), deployLogsCell(m.Source),
			deployLogsCell(m.Actor), deployLogsCell(commit), deployLogResult(m), deployLogDuration(m), humanSize(m.Bytes))
	}
	return tw.Flush()
}

// deployLogResult is a log's RESULT, as the dashboard words it.
func deployLogResult(m deploylog.Meta) string {
	if m.Unfinished() {
		return "unfinished"
	}
	switch m.Outcome {
	case deploylog.OutcomeOK:
		return "deployed"
	case deploylog.OutcomeProblems:
		return "deployed with problems"
	}
	return "failed"
}

// deployLogDuration is a finished deploy's time, to the second; "-" while it is unfinished.
func deployLogDuration(m deploylog.Meta) string {
	if m.Unfinished() || m.Started.IsZero() {
		return "-"
	}
	// Intentional: a clock stepped back during the deploy reads as no time, as the log's result line has it.
	return max(m.Finished.Sub(m.Started), 0).Round(time.Second).String()
}

// deployLogsCell is a sidecar field fit for one table cell: "-" when empty, and a tab or another
// character that is not printable (a terminal escape) shown as "?".
func deployLogsCell(s string) string {
	if s == "" {
		return "-"
	}
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, s)
}

func deployLogsPrint(st *deploylog.Store, app string, id int64, stdout io.Writer) error {
	_, rc, err := st.Open(app, id)
	if errors.Is(err, deploylog.ErrNotFound) {
		return &exitError{code: 1, err: fmt.Errorf("deploy log %d of %s not found", id, app)}
	}
	if err != nil {
		return deployLogsErr(err)
	}
	defer rc.Close()
	if deployLogsTerminal(stdout) {
		return deployLogsTerminalCopy(stdout, rc)
	}
	_, err = io.Copy(stdout, rc)
	return err
}

// deployLogsTerminal reports whether w is a terminal (a character device); a var so tests can choose.
var deployLogsTerminal = func(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// deployLogsTerminalCopy copies src to dst with every control character written as '?': each byte below 0x20
// but '\n' and '\t', DEL, and C1 (U+0080–U+009F, and a byte 0x80–0x9F that is not part of a UTF-8
// character). A log Mooring writes has none, but the file is read as it is on disk; any other byte, UTF-8 or
// not, is copied as it is. It reads by character, so one split across two reads is still seen whole.
func deployLogsTerminalCopy(dst io.Writer, src io.Reader) error {
	br, bw := bufio.NewReader(src), bufio.NewWriter(dst)
	for {
		c, err := br.ReadByte()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			// What was read before the failure is shown; the read error is the one returned.
			_ = bw.Flush()
			return err
		}
		if c < utf8.RuneSelf {
			if c < 0x20 && c != '\n' && c != '\t' || c == 0x7f {
				c = '?'
			}
			if err := bw.WriteByte(c); err != nil {
				return err
			}
			continue
		}
		_ = br.UnreadByte() // right after a ReadByte it can't fail
		r, n, err := br.ReadRune()
		if err != nil {
			return err
		}
		switch {
		case r >= 0x80 && r <= 0x9f, r == utf8.RuneError && n == 1 && c <= 0x9f:
			err = bw.WriteByte('?')
		case n == 1: // a byte that is not part of a UTF-8 character, as it is
			err = bw.WriteByte(c)
		default: // a valid character: written back as the same bytes
			_, err = bw.WriteRune(r)
		}
		if err != nil {
			return err
		}
	}
	return bw.Flush()
}
