package web

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A release job's dependency counts as started while Docker runs it, restarts it or has it paused, as the
// mount guard counts a container that may run; a created or exited one doesn't.
func TestReleaseDepsRunningCountsEveryStateThatMayRun(t *testing.T) {
	for state, want := range map[string]bool{"running": true, "restarting": true, "paused": true, "created": false, "exited": false, "dead": false} {
		t.Run(state, func(t *testing.T) {
			e := redirectEnv(t)
			eng := newFakeEngine(t, &fakeCtr{ID: strings.Repeat("ab", 32), Name: "shop-db-1", Project: "shop", Service: "db", State: state})
			e.srv.docker = eng.client()
			got := e.srv.releaseDepsRunning(context.Background(), "shop", []string{"db"}, nil)
			if (len(got) == 1) != want {
				t.Errorf("releaseDepsRunning = %q, want started=%v", got, want)
			}
		})
	}
}

// A paced step the start guard refused ran no docker command, so it left no container: with every step
// refused, the deploy reads nothing and is handled as one that started nothing (the compose file it replaced
// goes back), as a refused all-at-once up is.
func TestPacedStepsTheGuardRefusedStartedNothing(t *testing.T) {
	r := deployRolloutResult{steps: []string{"web"}, problems: []rolloutProblem{{Service: "web", Reason: "start failed: not started: x", Refused: true}}}
	s := redirectEnv(t).srv
	s.docker = nil // no read plane: a read would fail
	if left, ok := s.failedStartsLeftContainers(context.Background(), "shop", r); len(left) != 0 || !ok {
		t.Errorf("failedStartsLeftContainers = %q, %v; want nothing left, read not needed", left, ok)
	}
	r.problems = append(r.problems, rolloutProblem{Service: "web", Reason: "start failed: exit 1"})
	if _, ok := s.failedStartsLeftContainers(context.Background(), "shop", r); ok {
		t.Error("a step that ran compose and failed must still be read")
	}

	for _, atOnce := range []bool{false, true} {
		name := map[bool]string{false: "paced", true: "all-at-once"}[atOnce]
		t.Run(name, func(t *testing.T) {
			web := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "running"}
			m := newMountDeploy(t, web)
			web.Mounts = []fakeMount{m.bind("data", true)}
			if !atOnce {
				m.paced()
			}
			m.probe = func(l string) {
				if strings.HasPrefix(l, "starting 1 service(s) one at a time") || strings.HasPrefix(l, "$ docker compose up -d --remove-orphans") {
					m.engine.mu.Lock()
					m.engine.failList = true // the socket proxy goes down here and stays down
					m.engine.mu.Unlock()
				}
			}
			_, err := m.deployWith(t, mountReleaseYAML("          - {source: data/sub, target: /sub}\n"), atOnce)
			if err == nil {
				t.Fatalf("deploy must fail\n%s", m.output())
			}
			if calls := strings.Join(m.docker.calls(), "\n"); strings.Contains(calls, " up ") {
				t.Fatalf("test setup: the guard must refuse before compose runs, but an up ran:\n%s", calls)
			}
			b, _ := os.ReadFile(appComposeFile(m.e.srv, "shop"))
			if strings.Contains(string(b), "/sub") {
				t.Errorf("the new compose file stays although every start was refused before compose ran\n%s", m.output())
			}
			if strings.Contains(m.output(), "kept the new compose file") {
				t.Errorf("says it kept the new compose file\n%s", m.output())
			}
		})
	}
}

// A registration list that isn't a JSON list of app names still stops the deploy (and the start-time
// pass), with a text that names the settings row and how to clear it, not the database-write advice.
func TestMalformedRegistrationListNamesTheRow(t *testing.T) {
	for _, c := range []struct{ marker, key string }{
		{"1", certBindingRecordsPendingSetting},
		{"", certBindingRecordsDeployedSetting},
	} {
		t.Run(c.key, func(t *testing.T) {
			e := redirectEnv(t)
			ctx := context.Background()
			if c.marker != "" {
				if _, err := e.srv.db.Exec(`INSERT INTO settings(key, value) VALUES(?, ?)`, certBindingRecordsSetting, c.marker); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := e.srv.db.Exec(`INSERT INTO settings(key, value) VALUES(?, 'not json')`, c.key); err != nil {
				t.Fatal(err)
			}
			check := func(what string, err error) {
				t.Helper()
				if err == nil {
					t.Fatalf("%s: must fail closed on the malformed list", what)
				}
				msg := err.Error()
				// As the mooring user (root can leave root-owned -wal/-shm files Mooring can't open), on this
				// server's database.
				clear := "sudo -u mooring sqlite3 " + filepath.Join(e.srv.cfg.DataDir, "mooring.db") + " \"DELETE FROM settings WHERE key = '" + c.key + "'\""
				if !strings.Contains(msg, "settings row "+c.key) || !strings.Contains(msg, clear) {
					t.Errorf("%s: %q doesn't name the row and how to clear it (%s)", what, msg, clear)
				}
				if strings.Contains(msg, "accepts writes") {
					t.Errorf("%s: %q gives the database-write advice", what, msg)
				}
			}
			check("deploy", e.srv.registerCertBindings(ctx, "blog", certBindingDef(t), func(string) {}))
			if c.marker != "" {
				_, perr := e.srv.registerCertBindingRecords(ctx)
				check("start-time pass", perr)
			}
		})
	}
}

// The database path in the clean-up command is quoted when a shell would split or expand it.
func TestMalformedRegistrationListQuotesTheDatabasePath(t *testing.T) {
	for db, want := range map[string]string{
		"/var/lib/mooring/mooring.db":   " /var/lib/mooring/mooring.db ",
		"/srv/my data/mooring.db":       " '/srv/my data/mooring.db' ",
		"/srv/o'brien/$HOME/mooring.db": ` '/srv/o'\''brien/$HOME/mooring.db' `,
	} {
		msg := (&appListMalformed{key: certBindingRecordsPendingSetting, err: errors.New("x"), db: db}).Error()
		if !strings.Contains(msg, "sudo -u mooring sqlite3"+want) {
			t.Errorf("%s: %q, want the path as%s", db, msg, want)
		}
	}
}
