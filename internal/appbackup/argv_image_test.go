package appbackup

import (
	"slices"
	"testing"
)

// Every `docker run` of a backup or a restore ends its flags with "--" right before the image, so an image
// name can never be read as a docker flag.
func TestDockerRunEndsFlagsBeforeTheImage(t *testing.T) {
	const img = "busybox:1.36"
	check := func(name string, argv []string) {
		t.Helper()
		i := slices.Index(argv, img)
		if i < 1 || argv[i-1] != "--" {
			t.Errorf("%s: %q has no \"--\" right before the image", name, argv)
		}
	}
	argv, cleanup, err := buildArgv(Spec{Kind: KindVolume, Volume: "shop_data", Image: img}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cleanup()
	check("volume backup", argv)
	argv, cleanup, err = buildArgv(Spec{Kind: KindPostgres, Image: img, Network: "shop_default", Host: "db", User: "app", DBName: "shopdb", Password: "pw"}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cleanup()
	check("database backup", argv)
	check("volume restore", restoreArgv("shop_data", img))
}
