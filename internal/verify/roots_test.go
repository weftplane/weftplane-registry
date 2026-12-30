package verify

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func writePEM(t *testing.T, path, typ string, der []byte) {
	t.Helper()
	raw := pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLoadRoots(t *testing.T) {
	dir := t.TempDir()
	_, caDER, _ := makeCA(t)
	writePEM(t, filepath.Join(dir, "fulcio-root.pem"), "CERTIFICATE", caDER)

	rekorPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	rekorDER, err := x509.MarshalPKIXPublicKey(rekorPub)
	if err != nil {
		t.Fatal(err)
	}
	writePEM(t, filepath.Join(dir, "rekor-pubkey.pem"), "PUBLIC KEY", rekorDER)

	keyringPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	keyringDER, err := x509.MarshalPKIXPublicKey(keyringPub)
	if err != nil {
		t.Fatal(err)
	}
	writePEM(t, filepath.Join(dir, "keyring.pem"), "PUBLIC KEY", keyringDER)
	if err := os.WriteFile(filepath.Join(dir, "identity"), []byte(`^ci@example\.com$`), 0o600); err != nil {
		t.Fatal(err)
	}

	roots, err := LoadRoots(dir)
	if err != nil {
		t.Fatalf("LoadRoots: %v", err)
	}
	if roots.CertPool == nil || len(roots.RekorKeys) != 1 || len(roots.Keyring) != 1 || roots.Identity == nil {
		t.Fatalf("roots incomplete: %+v", roots)
	}
	if !roots.Identity.MatchString("ci@example.com") || roots.Identity.MatchString("evil@example.com") {
		t.Fatal("identity allowlist not loaded correctly")
	}
}

func TestLoadRootsRejectsEmptyAndMalformed(t *testing.T) {
	if _, err := LoadRoots(t.TempDir()); err == nil {
		t.Fatal("empty roots directory accepted")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "keyring.pem"), []byte("not pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRoots(dir); err == nil {
		t.Fatal("malformed keyring accepted")
	}
}
