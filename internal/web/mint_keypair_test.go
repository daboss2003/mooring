package web

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"slices"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/envstore"
)

// ed25519PairMatches reports whether the stored (base64 PEM) private and public halves are one Ed25519 pair.
func ed25519PairMatches(t *testing.T, priv, pub string) bool {
	t.Helper()
	block := func(v string) []byte {
		raw, err := base64.StdEncoding.DecodeString(v)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := pem.Decode(raw)
		if b == nil {
			t.Fatalf("not PEM: %.40q", raw)
		}
		return b.Bytes
	}
	k, err := x509.ParsePKCS8PrivateKey(block(priv))
	if err != nil {
		t.Fatal(err)
	}
	p, err := x509.ParsePKIXPublicKey(block(pub))
	if err != nil {
		t.Fatal(err)
	}
	return k.(ed25519.PrivateKey).Public().(ed25519.PublicKey).Equal(p)
}

// The round 8 re-audit's L2: a deploy mints keypair K (K and K_PUB) while an operator sets K, or K_PUB, on the
// Env page. Saving the minted half still missing would leave two halves of different pairs. A minted pair is
// saved only while neither half has a value, with a line saying so when it isn't; the operator's value stays,
// the other half stays empty, and another pair minted in the same deploy is saved whole. A half already stored
// when the deploy reads the store gets no pair minted at all.
func TestMintSavesAKeypairOnlyWhileNeitherHalfHasAValue(t *testing.T) {
	for _, c := range []struct {
		name   string
		before string // a half stored before the deploy ("": none)
		during string // a half the operator sets while K is minted ("": none)
		line   string
	}{
		{"K set meanwhile", "", "K", "minted keypair K not saved: K was given a value while it was minted; K and K_PUB must come from one pair: set both on the Environment page, or remove K and deploy again"},
		{"K_PUB set meanwhile", "", "K_PUB", "minted keypair K not saved: K_PUB was given a value while it was minted; K and K_PUB must come from one pair: set both on the Environment page, or remove K_PUB and deploy again"},
		{"K_PUB stored already", "K_PUB", "", "keypair K not minted: K_PUB has a value; K and K_PUB must come from one pair: set both on the Environment page, or remove K_PUB and deploy again"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
			ctx := context.Background()
			var initial []envstore.Entry
			if c.before != "" {
				initial = append(initial, histSecret(c.before, "operator-value"))
			}
			initial = append(initial, histLit("KEEP", "1"))
			saveEnvEntries(t, e, "app", initial...)
			var lines []string
			onLine := func(l string) {
				lines = append(lines, l)
				if l == "minted secret K" && c.during != "" {
					// What an Env page save does meanwhile: read the store, add the value, save it.
					saveEnvEntries(t, e, "app", append(currentEntries(t, e, "app"), histSecret(c.during, "operator-value"))...)
				}
			}
			def := genDef("app", definition.Secret{Name: "K", Generate: "ed25519"}, definition.Secret{Name: "L", Generate: "ed25519"})
			if err := e.srv.mintGeneratedSecrets(ctx, "app", def, onLine); err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(lines, c.line) {
				t.Errorf("deploy log lacks %q:\n%s", c.line, strings.Join(lines, "\n"))
			}
			if c.before != "" && slices.Contains(lines, "minted secret K") {
				t.Error("a pair was minted for K although K_PUB was stored")
			}
			got := storedEnv(t, e, "app")
			set := c.before + c.during
			other := map[string]string{"K": "K_PUB", "K_PUB": "K"}[set]
			if got[set] != (envValue{"operator-value", true}) {
				t.Errorf("%s = %+v, want the operator's value", set, got[set])
			}
			if v, ok := got[other]; ok {
				t.Errorf("%s was saved (%.20q…) next to the operator's %s: two halves of different pairs", other, v.value, set)
			}
			if got["KEEP"] != (envValue{"1", false}) {
				t.Errorf("KEEP = %+v", got["KEEP"])
			}
			l, lp := got["L"], got["L_PUB"]
			if !l.secret || !lp.secret || !ed25519PairMatches(t, l.value, lp.value) {
				t.Errorf("the other keypair minted alongside must be saved whole, as one pair: L %v, L_PUB %v", l.secret, lp.secret)
			}
		})
	}
}
