package downloadkeys_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"qits.wohlben.eu/qits-idp-goservice/internal/downloadkeys"
	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
)

func TestMain(m *testing.M) { testkit.Main(m) }

func TestTheSigningKeyIsMadeOnceAndReadByEveryone(t *testing.T) {
	pool := testkit.Database(t)
	keys := make([]ed25519.PublicKey, 8)
	var wg sync.WaitGroup
	for n := range keys {
		wg.Go(func() {
			k, err := downloadkeys.NewStore(pool).Key(t.Context())
			if err != nil {
				t.Error(err)
				return
			}
			keys[n] = k.Public()
		})
	}
	wg.Wait()
	for _, k := range keys {
		if len(k) == 0 || !k.Equal(keys[0]) {
			t.Fatal("two tasks sign with different keys")
		}
	}
}

func TestTheKeyIsNeverPrinted(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, 32)
	k, err := downloadkeys.NewKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	slog.New(slog.NewTextHandler(&out, nil)).Info("x", "key", k, "value", *k)
	slog.New(slog.NewJSONHandler(&out, nil)).Info("x", "key", k, "value", *k)
	raw, _ := json.Marshal(map[string]any{"key": k, "value": *k})
	fmt.Fprintf(&out, "%v %+v %#v %s %v %#v %s", k, k, k, k, *k, *k, raw)
	for _, form := range []string{string(seed), hex.EncodeToString(seed), base64.StdEncoding.EncodeToString(seed)[:42], base64.RawURLEncoding.EncodeToString(seed)[:42], "7 7 7 7", "0x7, 0x7"} {
		if strings.Contains(out.String(), form) {
			t.Errorf("printed: %s", out.String())
		}
	}
	if _, err := downloadkeys.NewKey(seed[:31]); err == nil {
		t.Error("a short seed is a key")
	}
}

// A golden master is published: no token that connects a device may stand in one.
func TestNoTokenIsInTheGoldenMasters(t *testing.T) {
	err := filepath.WalkDir("../../golden-masters", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(path)
		if err == nil && (bytes.Contains(raw, []byte("qits_idp_")) || bytes.Contains(raw, []byte("qk1."))) {
			t.Errorf("%s has a token or a key", path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}
