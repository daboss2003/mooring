package main

import (
	"bytes"
	"errors"
	"flag"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/daboss2003/mooring/internal/deploylog"
)

var deployLogsT0 = time.Date(2026, 12, 22, 14, 3, 10, 0, time.UTC)

const deployLogsCommit = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b"

// deployLogsRunCode runs the command as main does: its exit status and what it printed.
func deployLogsRunCode(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	err := deployLogsRun(args, &out, &errb)
	return exitStatus("deploy-logs", err, &errb), out.String(), errb.String()
}

// deployLogsBegin starts a log of app shop the way a deploy does, writes lines, and finishes it
// after took unless outcome is "" (a deploy that never finished).
func deployLogsBegin(t *testing.T, root string, m deploylog.Meta, start time.Time, lines []string, outcome, errText string, took time.Duration) int64 {
	t.Helper()
	if m.App == "" {
		m.App = "shop"
	}
	l, err := deploylog.NewStore(root).Begin(m, nil, start)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range lines {
		l.Line(line)
	}
	if outcome != "" {
		if err := l.Finish(outcome, errText, start.Add(took)); err != nil {
			t.Fatal(err)
		}
	}
	return l.ID()
}

// deployLogsSize is the SIZE cell of a log file: its size on disk, as humanSize writes it.
func deployLogsSize(t *testing.T, root, app string, id int64) string {
	t.Helper()
	fi, err := os.Stat(filepath.Join(root, app, strconv.FormatInt(id, 10)+".log"))
	if err != nil {
		t.Fatal(err)
	}
	return humanSize(fi.Size())
}

// deployLogsTable splits the list's lines into cells at the header's column starts (tabwriter
// starts every cell of a column where the column's title starts).
func deployLogsTable(t *testing.T, out string) (header []string, rows [][]string) {
	t.Helper()
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) == 0 {
		t.Fatalf("no output")
	}
	var starts []int
	for i := 0; i < len(lines[0]); i++ {
		if lines[0][i] != ' ' && (i == 0 || lines[0][i-1] == ' ') {
			starts = append(starts, i)
		}
	}
	cut := func(line string) []string {
		var cells []string
		for j, s := range starts {
			end := len(line)
			if j+1 < len(starts) {
				end = min(starts[j+1], len(line))
			}
			if s > len(line) {
				cells = append(cells, "")
				continue
			}
			cells = append(cells, strings.TrimSpace(line[s:end]))
		}
		return cells
	}
	header = cut(lines[0])
	for _, line := range lines[1:] {
		rows = append(rows, cut(line))
	}
	return header, rows
}

func TestDeployLogsList(t *testing.T) {
	cfg, data := cliHost(t)
	root := filepath.Join(data, "deploy-logs")
	var long []string
	for i := range 200 {
		long = append(long, strings.Repeat("x", 90)+" line "+strconv.Itoa(i))
	}
	id1 := deployLogsBegin(t, root, deploylog.Meta{Source: "manual", Actor: "operator", Commit: deployLogsCommit},
		deployLogsT0, []string{"$ docker compose build", "built web"}, deploylog.OutcomeOK, "", 102*time.Second)
	id2 := deployLogsBegin(t, root, deploylog.Meta{Source: "webhook", Actor: "webhook", Commit: deployLogsCommit},
		deployLogsT0.Add(time.Hour), long, deploylog.OutcomeFailed, "docker compose build failed: exit status 1", 185400*time.Millisecond)
	id3 := deployLogsBegin(t, root, deploylog.Meta{Source: "rollback", Actor: "operator", Commit: "0f0e0d0c0b0a", Rollback: true},
		deployLogsT0.Add(2*time.Hour), []string{"⚠ worker: unhealthy"}, deploylog.OutcomeProblems, "", 45600*time.Millisecond)
	// A sidecar that is gone: the log is listed with its id and size only.
	id4 := deployLogsBegin(t, root, deploylog.Meta{Source: "api", Actor: "api:example-token", Commit: deployLogsCommit},
		deployLogsT0.Add(3*time.Hour), []string{"one line"}, deploylog.OutcomeOK, "", time.Second)
	if err := os.Remove(filepath.Join(root, "shop", strconv.FormatInt(id4, 10)+".json")); err != nil {
		t.Fatal(err)
	}
	// Mooring stopped during this deploy: started, never finished.
	id5 := deployLogsBegin(t, root, deploylog.Meta{Source: "preview", Actor: "webhook", Commit: deployLogsCommit},
		deployLogsT0.Add(4*time.Hour), long[:3], "", "", 0)
	// Another app's log is not listed.
	deployLogsBegin(t, root, deploylog.Meta{App: "other", Source: "manual", Actor: "operator", Commit: deployLogsCommit},
		deployLogsT0, nil, deploylog.OutcomeOK, "", time.Second)

	for _, args := range [][]string{{"shop", "--config", cfg}, {"--config", cfg, "shop"}, {"-config=" + cfg, "shop"}} {
		code, out, errOut := deployLogsRunCode(t, args...)
		if code != 0 || errOut != "" {
			t.Fatalf("%q: exit %d, stderr %q", args, code, errOut)
		}
		header, rows := deployLogsTable(t, out)
		if want := []string{"ID", "STARTED", "TRIGGER", "BY", "COMMIT", "RESULT", "DURATION", "SIZE"}; strings.Join(header, "|") != strings.Join(want, "|") {
			t.Fatalf("header %q, want %q\n%s", header, want, out)
		}
		want := [][]string{
			{strconv.FormatInt(id5, 10), "2026-12-22 18:03:10 UTC", "preview", "webhook", "1a2b3c4d5e6f", "unfinished", "-", deployLogsSize(t, root, "shop", id5)},
			{strconv.FormatInt(id4, 10), "-", "-", "-", "-", "unfinished", "-", deployLogsSize(t, root, "shop", id4)},
			{strconv.FormatInt(id3, 10), "2026-12-22 16:03:10 UTC", "rollback", "operator", "0f0e0d0c0b0a", "deployed with problems", "46s", deployLogsSize(t, root, "shop", id3)},
			{strconv.FormatInt(id2, 10), "2026-12-22 15:03:10 UTC", "webhook", "webhook", "1a2b3c4d5e6f", "failed", "3m5s", deployLogsSize(t, root, "shop", id2)},
			{strconv.FormatInt(id1, 10), "2026-12-22 14:03:10 UTC", "manual", "operator", "1a2b3c4d5e6f", "deployed", "1m42s", deployLogsSize(t, root, "shop", id1)},
		}
		if len(rows) != len(want) {
			t.Fatalf("%d rows, want %d:\n%s", len(rows), len(want), out)
		}
		for i := range want {
			if got := strings.Join(rows[i], "|"); got != strings.Join(want[i], "|") {
				t.Errorf("row %d:\n got %s\nwant %s\n%s", i, got, strings.Join(want[i], "|"), out)
			}
		}
	}
	// Both size forms appear: a short log in bytes, the long one in KiB.
	if s := deployLogsSize(t, root, "shop", id1); !strings.HasSuffix(s, " B") {
		t.Errorf("short log size %q, want bytes", s)
	}
	if s := deployLogsSize(t, root, "shop", id2); !strings.HasSuffix(s, " KiB") {
		t.Errorf("long log size %q, want KiB", s)
	}
}

// A cell with a tab or a control character would break the table or reach the terminal.
func TestDeployLogsListCells(t *testing.T) {
	cfg, data := cliHost(t)
	root := filepath.Join(data, "deploy-logs")
	id := deployLogsBegin(t, root, deploylog.Meta{Source: "man\tual", Actor: "op\x1b[2Jerator", Commit: deployLogsCommit},
		deployLogsT0, nil, deploylog.OutcomeOK, "", time.Second)
	code, out, errOut := deployLogsRunCode(t, "shop", "--config", cfg)
	if code != 0 || errOut != "" {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	if strings.ContainsAny(out, "\t\x1b") {
		t.Fatalf("control characters in the list: %q", out)
	}
	_, rows := deployLogsTable(t, out)
	if len(rows) != 1 || rows[0][0] != strconv.FormatInt(id, 10) || rows[0][2] != "man?ual" || rows[0][3] != "op?[2Jerator" {
		t.Fatalf("rows %q\n%s", rows, out)
	}
}

func TestDeployLogsListEmpty(t *testing.T) {
	cfg, data := cliHost(t)
	// No deploy-logs folder at all, then one with another app's logs only.
	for _, prepare := range []func(){
		func() {},
		func() {
			deployLogsBegin(t, filepath.Join(data, "deploy-logs"), deploylog.Meta{App: "other", Source: "manual", Actor: "operator"},
				deployLogsT0, nil, deploylog.OutcomeOK, "", time.Second)
		},
	} {
		prepare()
		code, out, errOut := deployLogsRunCode(t, "shop", "--config", cfg)
		if code != 0 || out != "no deploy logs for shop\n" || errOut != "" {
			t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
		}
	}
}

func TestDeployLogsPrint(t *testing.T) {
	cfg, data := cliHost(t)
	root := filepath.Join(data, "deploy-logs")
	deployLogsBegin(t, root, deploylog.Meta{Source: "manual", Actor: "operator", Commit: deployLogsCommit},
		deployLogsT0, []string{"first deploy"}, deploylog.OutcomeOK, "", time.Second)
	id := deployLogsBegin(t, root, deploylog.Meta{Source: "manual", Actor: "operator", Commit: deployLogsCommit},
		deployLogsT0.Add(time.Hour), []string{"$ docker compose build", "naïve ✓ line", "  indented"}, deploylog.OutcomeFailed, "build failed", 3*time.Second)
	want, err := os.ReadFile(filepath.Join(root, "shop", strconv.FormatInt(id, 10)+".log"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(want, []byte("naïve ✓ line\n")) || !bytes.HasPrefix(want, []byte("deploy shop @ 1a2b3c4d5e6f (manual, by operator)")) {
		t.Fatalf("fixture log %q", want)
	}
	sid := strconv.FormatInt(id, 10)
	for _, args := range [][]string{{"shop", sid, "--config", cfg}, {"--config", cfg, "shop", sid}, {"shop", "--config", cfg, sid}} {
		code, out, errOut := deployLogsRunCode(t, args...)
		if code != 0 || errOut != "" {
			t.Fatalf("%q: exit %d, stderr %q", args, code, errOut)
		}
		if out != string(want) {
			t.Fatalf("%q: printed\n%q\nwant\n%q", args, out, want)
		}
	}
	// An unfinished log prints as far as it got.
	id = deployLogsBegin(t, root, deploylog.Meta{Source: "manual", Actor: "operator", Commit: deployLogsCommit},
		deployLogsT0.Add(2*time.Hour), []string{"still building"}, "", "", 0)
	code, out, _ := deployLogsRunCode(t, "shop", strconv.FormatInt(id, 10), "--config", cfg)
	if code != 0 || !strings.HasSuffix(out, "still building\n") || strings.Contains(out, "result:") {
		t.Fatalf("unfinished: exit %d, %q", code, out)
	}
}

// deployLogsRaw is a log of shop whose file holds raw (a log written by another version, or changed on
// disk): Line itself never writes control characters.
func deployLogsRaw(t *testing.T, raw string) (cfg, id string) {
	t.Helper()
	cfg, data := cliHost(t)
	root := filepath.Join(data, "deploy-logs")
	n := deployLogsBegin(t, root, deploylog.Meta{Source: "manual", Actor: "operator", Commit: deployLogsCommit},
		deployLogsT0, nil, deploylog.OutcomeOK, "", time.Second)
	id = strconv.FormatInt(n, 10)
	if err := os.WriteFile(filepath.Join(root, "shop", id+".log"), []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfg, id
}

// deployLogsForceTerminal makes the command see a terminal (true) or a pipe or file (false) on stdout.
func deployLogsForceTerminal(t *testing.T, terminal bool) {
	t.Helper()
	saved := deployLogsTerminal
	deployLogsTerminal = func(io.Writer) bool { return terminal }
	t.Cleanup(func() { deployLogsTerminal = saved })
}

// deployLogsControlRaw holds every kind of byte the terminal filter tells apart.
const deployLogsControlRaw = "clear \x1b[2J bell \x07 csi8 \x9b csi \u009b del \x7f cr \r nul \x00 esc-c1 \u0085\n" +
	"tab\tkept café ✓ 𝄞 \ufffd lone-lead \xc3x lone-a0 \xa0y\n" +
	"cut at the end \xe2\x9c"

func TestDeployLogsPrintTerminal(t *testing.T) {
	cfg, id := deployLogsRaw(t, deployLogsControlRaw)
	deployLogsForceTerminal(t, true)
	code, out, errOut := deployLogsRunCode(t, "shop", id, "--config", cfg)
	if code != 0 || errOut != "" {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	want := "clear ?[2J bell ? csi8 ? csi ? del ? cr ? nul ? esc-c1 ?\n" +
		"tab\tkept café ✓ 𝄞 \ufffd lone-lead \xc3x lone-a0 \xa0y\n" +
		"cut at the end \xe2?"
	if out != want {
		t.Fatalf("printed\n%q\nwant\n%q", out, want)
	}
}

func TestDeployLogsPrintPipe(t *testing.T) {
	cfg, id := deployLogsRaw(t, deployLogsControlRaw)
	deployLogsForceTerminal(t, false)
	code, out, errOut := deployLogsRunCode(t, "shop", id, "--config", cfg)
	if code != 0 || errOut != "" {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	if out != deployLogsControlRaw {
		t.Fatalf("printed\n%q\nwant the file as it is\n%q", out, deployLogsControlRaw)
	}
}

// A log much longer than the reader's buffer, its multi-byte characters at every offset of a read: each
// is kept or replaced whole, wherever a read ends.
func TestDeployLogsPrintTerminalLong(t *testing.T) {
	// 21 bytes: with a buffer of 4096 bytes, every offset in the unit falls at a buffer's end somewhere.
	const unit, unitWant = "é✓𝄞\x1b[0m\u009b\x9b x!\t\n", "é✓𝄞?[0m?? x!\t\n"
	if len(unit)%2 == 0 {
		t.Fatal("the unit must not divide the buffer size")
	}
	raw := strings.Repeat(unit, (300<<10)/len(unit))
	want := strings.Repeat(unitWant, (300<<10)/len(unit))
	cfg, id := deployLogsRaw(t, raw)
	deployLogsForceTerminal(t, true)
	code, out, errOut := deployLogsRunCode(t, "shop", id, "--config", cfg)
	if code != 0 || errOut != "" {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	if out != want {
		i := 0
		for i < min(len(out), len(want)) && out[i] == want[i] {
			i++
		}
		t.Fatalf("printed %d bytes, want %d; first difference at byte %d: %q, want %q", len(out), len(want), i,
			out[i:min(i+24, len(out))], want[i:min(i+24, len(want))])
	}
	// Reads of one byte, and of 7, split every character.
	small, smallWant := strings.Repeat(unit, 3000), strings.Repeat(unitWant, 3000)
	for name, r := range map[string]func() io.Reader{
		"one byte": func() io.Reader { return iotest.OneByteReader(strings.NewReader(small)) },
		"7 bytes":  func() io.Reader { return &deployLogsChunks{s: small, n: 7} },
	} {
		var b bytes.Buffer
		if err := deployLogsTerminalCopy(&b, r()); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := b.String(); got != smallWant {
			t.Errorf("%s: %d bytes, want %d", name, len(got), len(smallWant))
		}
	}
}

// deployLogsChunks reads s n bytes at a time.
type deployLogsChunks struct {
	s string
	n int
}

func (c *deployLogsChunks) Read(p []byte) (int, error) {
	if c.s == "" {
		return 0, io.EOF
	}
	k := copy(p[:min(len(p), c.n)], c.s)
	c.s = c.s[k:]
	return k, nil
}

// A write that fails (a closed pipe) ends the print with its error.
func TestDeployLogsTerminalCopyWriteError(t *testing.T) {
	if err := deployLogsTerminalCopy(failWriter{}, strings.NewReader(strings.Repeat("x", 64<<10))); err == nil {
		t.Fatal("no error from a writer that fails")
	}
}

// A read that fails part-way (the file cut short under it) ends the print with its error, after what was read
// before it is written, filtered: the lines up to the failure are shown.
func TestDeployLogsTerminalCopyReadError(t *testing.T) {
	var out bytes.Buffer
	src := io.MultiReader(strings.NewReader("ok\x1b[31m\n"), iotest.ErrReader(errors.New("input/output error")))
	err := deployLogsTerminalCopy(&out, src)
	if err == nil || !strings.Contains(err.Error(), "input/output error") {
		t.Fatalf("err = %v, want the read error", err)
	}
	if got, want := out.String(), "ok?[31m\n"; got != want {
		t.Fatalf("written before the read error: %q, want %q", got, want)
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

// deployLogsTerminal itself: a character device is a terminal; a buffer, a file and a pipe are not.
func TestDeployLogsTerminalDetect(t *testing.T) {
	if deployLogsTerminal(&bytes.Buffer{}) {
		t.Error("a bytes.Buffer is a terminal")
	}
	f, err := os.Create(filepath.Join(t.TempDir(), "out.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if deployLogsTerminal(f) {
		t.Error("a regular file is a terminal")
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	defer pw.Close()
	if deployLogsTerminal(pw) {
		t.Error("a pipe is a terminal")
	}
	// A terminal is a character device; /dev/null is one a test can always open.
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Skip(err)
	}
	defer null.Close()
	if !deployLogsTerminal(null) {
		t.Error("a character device is not taken for a terminal")
	}
}

func TestDeployLogsUnknownID(t *testing.T) {
	cfg, data := cliHost(t)
	deployLogsBegin(t, filepath.Join(data, "deploy-logs"), deploylog.Meta{Source: "manual", Actor: "operator", Commit: deployLogsCommit},
		deployLogsT0, nil, deploylog.OutcomeOK, "", time.Second)
	for _, c := range []struct{ app, id string }{{"shop", "9"}, {"other", "1"}} {
		code, out, errOut := deployLogsRunCode(t, c.app, c.id, "--config", cfg)
		if want := "mooring deploy-logs: deploy log " + c.id + " of " + c.app + " not found\n"; code != 1 || out != "" || errOut != want {
			t.Errorf("%s %s: exit %d, stdout %q, stderr %q, want exit 1 and %q", c.app, c.id, code, out, errOut, want)
		}
	}
}

func TestDeployLogsUsage(t *testing.T) {
	cfg, data := cliHost(t)
	deployLogsBegin(t, filepath.Join(data, "deploy-logs"), deploylog.Meta{Source: "manual", Actor: "operator", Commit: deployLogsCommit},
		deployLogsT0, nil, deploylog.OutcomeOK, "", time.Second)
	withConfig := func(args ...string) []string { return append(args, "--config", cfg) }
	for _, args := range [][]string{
		withConfig(),
		withConfig("Shop"),
		withConfig("s"),
		withConfig("shop/../x"),
		withConfig("../shop"),
		withConfig("shop", "0"),
		withConfig("shop", "-1"),
		withConfig("shop", "+1"),
		withConfig("shop", "1.0"),
		withConfig("shop", "abc"),
		withConfig("shop", " 1"),
		withConfig("shop", "99999999999999999999"),
		withConfig("shop", "1", "2"),
		withConfig("shop", "1", "extra"),
		withConfig("shop", "--nope"),
		{"shop", "--config"}, // the flag without its value
	} {
		code, out, errOut := deployLogsRunCode(t, args...)
		if code != 2 || out != "" || errOut == "" {
			t.Errorf("%q: exit %d, stdout %q, stderr %q, want exit 2 and a usage message", args, code, out, errOut)
		}
	}
	// The usage message names the command's form.
	if _, _, errOut := deployLogsRunCode(t, "--config", cfg); !strings.Contains(errOut, "mooring deploy-logs <app> [<id>]") {
		t.Errorf("usage message %q", errOut)
	}
}

func TestDeployLogsPermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every file")
	}
	cfg, data := cliHost(t)
	root := filepath.Join(data, "deploy-logs")
	id := deployLogsBegin(t, root, deploylog.Meta{Source: "manual", Actor: "operator", Commit: deployLogsCommit},
		deployLogsT0, nil, deploylog.OutcomeOK, "", time.Second)
	appDir := filepath.Join(root, "shop")
	if err := os.Chmod(appDir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(appDir, 0o700) })
	for _, args := range [][]string{{"shop"}, {"shop", strconv.FormatInt(id, 10)}} {
		code, out, errOut := deployLogsRunCode(t, append(args, "--config", cfg)...)
		if code != 1 || out != "" || !strings.HasSuffix(errOut, "(run it with sudo)\n") {
			t.Errorf("%q: exit %d, stdout %q, stderr %q, want exit 1 and the sudo hint", args, code, out, errOut)
		}
	}
	// config.yaml that this user can't read.
	if err := os.Chmod(appDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cfg, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(cfg, 0o600) })
	code, out, errOut := deployLogsRunCode(t, "shop", "--config", cfg)
	if code != 1 || out != "" || !strings.HasSuffix(errOut, "(run it with sudo)\n") {
		t.Errorf("unreadable config: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	// Any other failure has no hint: a config.yaml that is not there.
	code, _, errOut = deployLogsRunCode(t, "shop", "--config", filepath.Join(t.TempDir(), "missing.yaml"))
	if code != 1 || strings.Contains(errOut, "sudo") {
		t.Errorf("missing config: exit %d, stderr %q", code, errOut)
	}
}

// deployLogsMainEnv makes TestDeployLogsMainHelper stand in for the binary: it runs main with the
// test binary's arguments after "--".
const deployLogsMainEnv = "MOORING_TEST_DEPLOY_LOGS_MAIN"

func TestDeployLogsMainHelper(t *testing.T) {
	if os.Getenv(deployLogsMainEnv) != "1" {
		t.Skip("run by TestDeployLogsMain")
	}
	os.Args = append([]string{"mooring"}, flag.Args()...)
	main()
	os.Exit(0)
}

// The command is reachable from main, with main's exit statuses.
func TestDeployLogsMain(t *testing.T) {
	cfg, data := cliHost(t)
	id := deployLogsBegin(t, filepath.Join(data, "deploy-logs"), deploylog.Meta{Source: "manual", Actor: "operator", Commit: deployLogsCommit},
		deployLogsT0, []string{"built web"}, deploylog.OutcomeOK, "", time.Second)
	run := func(args ...string) (int, string, string) {
		t.Helper()
		cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestDeployLogsMainHelper$", "-test.count=1", "--"}, args...)...)
		cmd.Env = append(os.Environ(), deployLogsMainEnv+"=1")
		var out, errb bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errb
		err := cmd.Run()
		var ee *exec.ExitError
		switch {
		case errors.As(err, &ee):
			return ee.ExitCode(), out.String(), errb.String()
		case err != nil:
			t.Fatal(err)
		}
		return 0, out.String(), errb.String()
	}
	if code, out, errOut := run("deploy-logs", "shop", "--config", cfg); code != 0 || !strings.HasPrefix(out, "ID ") || errOut != "" {
		t.Errorf("list: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if code, out, _ := run("deploy-logs", "shop", strconv.FormatInt(id, 10), "--config", cfg); code != 0 || !strings.Contains(out, "built web\n") {
		t.Errorf("print: exit %d, stdout %q", code, out)
	}
	if code, _, errOut := run("deploy-logs", "shop", "7", "--config", cfg); code != 1 || errOut != "mooring deploy-logs: deploy log 7 of shop not found\n" {
		t.Errorf("unknown id: exit %d, stderr %q", code, errOut)
	}
	if code, _, _ := run("deploy-logs", "Shop", "--config", cfg); code != 2 {
		t.Errorf("invalid app: exit %d, want 2", code)
	}
	if !strings.Contains(usage, "deploy-logs") {
		t.Error("the usage text does not list deploy-logs")
	}
}
