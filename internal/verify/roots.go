package verify

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// LoadRoots loads trust anchors from a directory (chart secret
// verification-roots): fulcio-root*.pem (certificate pool),
// rekor-pubkey*.pem (Rekor log keys), keyring*.pem (self-hosted signing
// keys), and an optional identity regexp file.
func LoadRoots(dir string) (*Roots, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("verification roots directory is empty")
	}
	st, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("verification roots path %q is not a directory", dir)
	}
	roots := &Roots{}
	certFiles, err := globFiles(dir, "fulcio-root*.pem", "fulcio-root*.crt")
	if err != nil {
		return nil, err
	}
	if len(certFiles) > 0 {
		pool, err := loadCertPool(certFiles)
		if err != nil {
			return nil, err
		}
		roots.CertPool = pool
	}
	rekorFiles, err := globFiles(dir, "rekor-pubkey*.pem")
	if err != nil {
		return nil, err
	}
	if len(rekorFiles) > 0 {
		keys, err := loadPublicKeys(rekorFiles)
		if err != nil {
			return nil, err
		}
		roots.RekorKeys = keys
	}
	keyringFiles, err := globFiles(dir, "keyring*.pem")
	if err != nil {
		return nil, err
	}
	if len(keyringFiles) > 0 {
		keys, err := loadPublicKeys(keyringFiles)
		if err != nil {
			return nil, err
		}
		roots.Keyring = keys
	}
	for _, name := range []string{"identity", "identity.regexp"} {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if pattern := strings.TrimSpace(string(raw)); pattern != "" {
			re, err := regexp.Compile(pattern)
			if err != nil {
				return nil, fmt.Errorf("invalid identity allowlist regexp: %w", err)
			}
			roots.Identity = re
		}
		break
	}
	if roots.Empty() {
		return nil, fmt.Errorf("no verification roots found in %q", dir)
	}
	return roots, nil
}

func globFiles(dir string, patterns ...string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, p := range patterns {
		matches, err := filepath.Glob(filepath.Join(dir, p))
		if err != nil {
			return nil, err
		}
		for _, m := range matches {
			info, err := os.Stat(m)
			if err != nil {
				return nil, err
			}
			if info.IsDir() || seen[m] {
				continue
			}
			seen[m] = true
			out = append(out, m)
		}
	}
	sort.Strings(out)
	return out, nil
}

func loadCertPool(files []string) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	added := 0
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		for len(raw) > 0 {
			var block *pem.Block
			block, raw = pem.Decode(raw)
			if block == nil {
				break
			}
			if block.Type != "CERTIFICATE" {
				continue
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", filepath.Base(f), err)
			}
			pool.AddCert(cert)
			added++
		}
	}
	if added == 0 {
		return nil, errors.New("fulcio root files contain no certificates")
	}
	return pool, nil
}

func loadPublicKeys(files []string) ([]crypto.PublicKey, error) {
	var keys []crypto.PublicKey
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		found := 0
		for len(raw) > 0 {
			var block *pem.Block
			block, raw = pem.Decode(raw)
			if block == nil {
				break
			}
			var key crypto.PublicKey
			switch block.Type {
			case "PUBLIC KEY":
				key, err = x509.ParsePKIXPublicKey(block.Bytes)
			case "RSA PUBLIC KEY":
				key, err = x509.ParsePKCS1PublicKey(block.Bytes)
			case "CERTIFICATE":
				var cert *x509.Certificate
				cert, err = x509.ParseCertificate(block.Bytes)
				if err == nil {
					key = cert.PublicKey
				}
			default:
				err = fmt.Errorf("unsupported PEM block %q", block.Type)
			}
			if err != nil {
				return nil, fmt.Errorf("%s: %w", filepath.Base(f), err)
			}
			switch key.(type) {
			case ed25519.PublicKey, *ecdsa.PublicKey, *rsa.PublicKey:
			default:
				return nil, fmt.Errorf("%s: unsupported key type %T", filepath.Base(f), key)
			}
			keys = append(keys, key)
			found++
		}
		if found == 0 {
			return nil, fmt.Errorf("%s: no public keys found", filepath.Base(f))
		}
	}
	return keys, nil
}
