package dockerexec_test

import (
	"regexp"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/dockerexec"
)

// The two helper images Mooring runs with an app's volume mounted (the backup/restore helper and the
// volume owner fix) are the same busybox, pinned by digest: a tag alone lets a registry or tag change
// decide what runs next to the data.
func TestDefaultHelperImagesDigestPinned(t *testing.T) {
	backup := (&config.Config{}).BackupHelperImage()
	if backup != dockerexec.ReconcileHelperImage {
		t.Errorf("backup helper %q and volume owner helper %q differ", backup, dockerexec.ReconcileHelperImage)
	}
	pinned := regexp.MustCompile(`^busybox:[0-9.]+@sha256:[0-9a-f]{64}$`)
	for name, ref := range map[string]string{"backups.helper_image default": backup, "dockerexec.ReconcileHelperImage": dockerexec.ReconcileHelperImage} {
		if !pinned.MatchString(ref) {
			t.Errorf("%s = %q; want busybox:<version>@sha256:<64 hex>", name, ref)
		}
	}
	// The pinned default is also a value backups.helper_image accepts when written out.
	key := "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=" // gitleaks:allow
	yml := "bind_addr: \"127.0.0.1:9000\"\nencryption_key: \"" + key + "\"\nip_allowlist: [\"127.0.0.1/32\"]\n" +
		"auth:\n  username: \"operator\"\n  password_hash: \"" + testHash + "\"\n" +
		"edge:\n  mode: \"managed\"\n  acme_email: \"ops@example.com\"\n  acme_ca: \"https://acme.example/directory\"\n" +
		"backups:\n  helper_image: \"" + backup + "\"\n"
	cfg, err := config.Parse([]byte(yml))
	if err != nil {
		t.Fatalf("the pinned default is refused as backups.helper_image: %v", err)
	}
	if got := cfg.BackupHelperImage(); got != backup || !strings.Contains(got, "@sha256:") {
		t.Errorf("BackupHelperImage() = %q", got)
	}
}

// testHash is an argon2id hash of a test password (no real account).
const testHash = "$argon2id$v=19$m=8192,t=2,p=1$4jT9/AFQfbik/QOGHuu1DQ$MUlSCwlH1JkXtA171Wt+0UnD+T9yPsNqG0HMvAY3Hc4"
