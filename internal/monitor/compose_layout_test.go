package monitor

import (
	"bytes"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/docker"
)

// labeled is a container of project shop whose compose labels claim workingDir and configFiles.
func labeled(id, workingDir, configFiles string) docker.Container {
	c := svcCtr(id, "web", "running", "Up 3 days")
	c.Labels[docker.LabelWorkingDir] = workingDir
	c.Labels[docker.LabelConfigFiles] = configFiles
	return c
}

const (
	layoutDir  = "/var/lib/mooring-apps/shop"
	layoutFile = "/var/lib/mooring/compose/shop/docker-compose.yml"
)

func shopLayout(project string) (string, []string, bool) {
	if project != "shop" {
		return "", nil, false
	}
	return layoutDir, []string{layoutFile}, true
}

// The write plane's compose target for an app comes from the layout, never from its containers' compose
// labels: a container created with labels naming another directory and file doesn't move it. The labels
// are kept apart, for display. Without a layout, or for a project it doesn't cover, there is no target.
func TestComposeTargetComesFromTheLayoutNotTheLabels(t *testing.T) {
	e := &scriptedEngine{list: []docker.Container{labeled("aa", "/tmp/evil", "/tmp/evil/compose.yml")}}
	m := newScriptedMonitor(t, e)

	snap, _ := e.poll(m)
	app := snap.AppByProject("shop")
	if app == nil || app.WorkingDir != "" || len(app.ConfigFiles) != 0 {
		t.Fatalf("without a layout the snapshot must carry no compose target, got %+v", app)
	}
	if app.LabelWorkingDir != "/tmp/evil" || !slices.Equal(app.LabelConfigFiles, []string{"/tmp/evil/compose.yml"}) {
		t.Fatalf("the labels are kept for display: %q %q", app.LabelWorkingDir, app.LabelConfigFiles)
	}

	m.SetComposeLayout(shopLayout)
	snap, _ = e.poll(m)
	app = snap.AppByProject("shop")
	if app.WorkingDir != layoutDir || !slices.Equal(app.ConfigFiles, []string{layoutFile}) {
		t.Fatalf("compose target = %q %q, want the layout's %q %q (labels must never steer it)", app.WorkingDir, app.ConfigFiles, layoutDir, layoutFile)
	}

	e.update(func() {
		other := labeled("bb", "/tmp/evil", "/tmp/evil/compose.yml")
		other.Labels[docker.LabelProject] = "mooring-ntfy"
		e.list = append(e.list, other)
	})
	snap, _ = e.poll(m)
	if a := snap.AppByProject("mooring-ntfy"); a == nil || a.WorkingDir != "" || a.ConfigFiles != nil {
		t.Fatalf("a project the layout doesn't cover gets no compose target, got %+v", a)
	}
}

// A container whose labels disagree with the layout is logged once per app and process: as a WARNING when
// it came from outside Mooring, at INFO when its labels are the layout of an earlier Mooring version (the
// compose file in the run dir). A container that agrees is not logged.
func TestDisagreeingComposeLabelsAreLoggedOnce(t *testing.T) {
	var buf bytes.Buffer
	e := &scriptedEngine{list: []docker.Container{
		labeled("aa", layoutDir, layoutFile),                      // created by this version
		labeled("bb", layoutDir, layoutDir+"/docker-compose.yml"), // an earlier version
		labeled("cc", "/tmp/evil", "/tmp/evil/compose.yml"),       // outside Mooring
	}}
	m := newScriptedMonitor(t, e)
	m.log = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	m.SetComposeLayout(shopLayout)
	for range 3 {
		e.poll(m)
	}
	var warns, infos []string
	for _, l := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		switch {
		case strings.Contains(l, "level=WARN") && strings.Contains(l, "compose labels"):
			warns = append(warns, l)
		case strings.Contains(l, "level=INFO") && strings.Contains(l, "earlier Mooring version"):
			infos = append(infos, l)
		}
	}
	if len(warns) != 1 || !strings.Contains(warns[0], "container=cc") || !strings.Contains(warns[0], "label_working_dir=/tmp/evil") {
		t.Fatalf("want one WARNING naming the foreign container, got %q\n%s", warns, buf.String())
	}
	if len(infos) != 1 || !strings.Contains(infos[0], "app=shop") {
		t.Fatalf("want one INFO line for the earlier version's containers, got %q\n%s", infos, buf.String())
	}
	if strings.Contains(buf.String(), "container=aa") || strings.Contains(buf.String(), "container=bb") {
		t.Fatalf("an agreeing or earlier-version container is never named in a warning:\n%s", buf.String())
	}
}
