package config

import (
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/crypto"
)

// A user hashed at another cost than the owner (an 8 MiB install, a user added with the 19 MiB
// default) is refused with the command that makes a matching hash. When the owner's hash has a time
// or parallelism `mooring hash-password` doesn't make, only re-hashing every account is offered.
func TestUserCostMismatchNamesFlag(t *testing.T) {
	hash := func(p crypto.Argon2Params) string {
		t.Helper()
		h, err := crypto.HashPassword([]byte("correct horse battery staple"), p)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	at := func(memKiB, time uint32) crypto.Argon2Params {
		p := crypto.DefaultArgon2Params
		p.Memory, p.Time = memKiB, time
		return p
	}
	users := func(h string) string {
		return "users:\n  - {username: dev1, password_hash: \"" + h + "\", role: deployer}"
	}
	for _, c := range []struct {
		name         string
		owner, user  crypto.Argon2Params
		want, reject []string
	}{
		{"8 MiB owner, 19 MiB user", at(8*1024, 2), at(19*1024, 2),
			[]string{"users[0].password_hash: argon2 cost must match the auth owner's (m=8 MiB)", "`sudo mooring hash-password --memory-mib 8`", "or hash every account again with the same settings"}, nil},
		{"19 MiB owner, 8 MiB user", at(19*1024, 2), at(8*1024, 2),
			[]string{"(m=19 MiB)", "--memory-mib 19`"}, nil},
		{"owner with 3 passes", at(19*1024, 3), at(19*1024, 2),
			[]string{"users[0].password_hash: argon2 cost must match the auth owner's: hash every account again with the same settings"}, []string{"--memory-mib"}},
		{"owner memory not a whole MiB", at(19*1024+512, 2), at(19*1024, 2),
			[]string{"hash every account again with the same settings"}, []string{"--memory-mib"}},
	} {
		_, err := Parse([]byte(rbacConfig(hash(c.owner), users(hash(c.user)))))
		if err == nil {
			t.Errorf("%s: accepted", c.name)
			continue
		}
		msg := err.Error()
		for _, w := range c.want {
			if !strings.Contains(msg, w) {
				t.Errorf("%s: %q lacks %q", c.name, msg, w)
			}
		}
		for _, r := range c.reject {
			if strings.Contains(msg, r) {
				t.Errorf("%s: %q has %q", c.name, msg, r)
			}
		}
	}
	// Equal costs (the rule's reason: sign-in timing must not tell which usernames exist) still pass.
	if _, err := Parse([]byte(rbacConfig(hash(at(19*1024, 2)), users(hash(at(19*1024, 2)))))); err != nil {
		t.Errorf("equal costs refused: %v", err)
	}
}
