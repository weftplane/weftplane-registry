package verify

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// --- fixture builders ---

func testManifestDigest(t *testing.T, seed string) (manifest []byte, digest string) {
	t.Helper()
	manifest = []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","annotations":{"test.seed":"` + seed + `"}}`)
	sum := sha256.Sum256(manifest)
	return manifest, "sha256:" + hex.EncodeToString(sum[:])
}

func simpleSigning(digest string) []byte {
	return []byte(`{"critical":{"image":{"docker-manifest-digest":"` + digest + `"}},"optional":{}}`)
}

// merkle tree per RFC 9162 §2.1.3 (SHA-256 MTH), used to build valid proofs.

func largestPow2LessThan(n uint64) uint64 {
	k := uint64(1)
	for k*2 < n {
		k *= 2
	}
	return k
}

func mth(leaves [][]byte) []byte {
	if len(leaves) == 1 {
		return leafHash(leaves[0])
	}
	k := largestPow2LessThan(uint64(len(leaves)))
	return hashChildren(mth(leaves[:k]), mth(leaves[k:]))
}

func inclusionPath(index, size uint64, leaves [][]byte) [][]byte {
	if size == 1 {
		return nil
	}
	k := largestPow2LessThan(size)
	if index < k {
		return append(inclusionPath(index, k, leaves[:k]), mth(leaves[k:]))
	}
	return append(inclusionPath(index-k, size-k, leaves[k:]), mth(leaves[:k]))
}

func genEd25519(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

// makeCheckpoint renders a signed tlog checkpoint note: the signature covers
// the note text including its final newline, not the separating blank line.
func makeCheckpoint(t *testing.T, origin string, size uint64, root []byte, key ed25519.PrivateKey) string {
	t.Helper()
	signed := origin + "\n" + strconv.FormatUint(size, 10) + "\n" + base64.StdEncoding.EncodeToString(root) + "\n"
	sig := ed25519.Sign(key, []byte(signed))
	return signed + "\n— " + origin + "-key " + base64.StdEncoding.EncodeToString(sig) + "\n"
}

// tamperSizeLine rewrites the tree-size line after signing.
func tamperSizeLine(note, replacement string) string {
	lines := strings.Split(note, "\n")
	lines[1] = replacement
	return strings.Join(lines, "\n")
}

func signPayload(t *testing.T, signer crypto.Signer, payloadType string, payload []byte) []byte {
	t.Helper()
	pae := PAE(payloadType, payload)
	switch k := signer.(type) {
	case ed25519.PrivateKey:
		return ed25519.Sign(k, pae)
	case *ecdsa.PrivateKey:
		hash := sha256.Sum256(pae)
		sig, err := ecdsa.SignASN1(rand.Reader, k, hash[:])
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	t.Fatal("unsupported signer")
	return nil
}

func makeBundle(t *testing.T, chain []rawCert, signer crypto.Signer, payloadType string, payload []byte, tlog []tlogEntry) []byte {
	t.Helper()
	return buildBundle(t, chain, payloadType, payload, tlog, signPayload(t, signer, payloadType, payload))
}

// buildBundle assembles the bundle JSON around a pre-made signature, so a
// tlog entry's canonicalized body can bind the exact envelope signature
// (ECDSA is randomized — the signature must be created once).
func buildBundle(t *testing.T, chain []rawCert, payloadType string, payload []byte, tlog []tlogEntry, sig []byte) []byte {
	t.Helper()
	bundle := sigstoreBundle{MediaType: "application/vnd.dev.sigstore.bundle.v0.3+json"}
	if chain != nil {
		bundle.VerificationMaterial.X509CertificateChain = &rawCertChain{Certificates: chain}
	}
	bundle.VerificationMaterial.TlogEntries = tlog
	bundle.DSSEEnvelope = dsselEnvelope{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures:  []dsseSignature{{Sig: base64.StdEncoding.EncodeToString(sig), KeyID: "test-key"}},
	}
	raw, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// provenEntry builds a tlog entry proven into a 3-leaf tree (index 1)
// checkpointed by logPriv, whose canonicalized body binds sig and, when
// integrated > 0, records that integrated time.
func provenEntry(t *testing.T, sig []byte, integrated int64, logPriv ed25519.PrivateKey) tlogEntry {
	t.Helper()
	spec := `{"sign":{"content":"` + base64.StdEncoding.EncodeToString(sig) + `"}}`
	if integrated > 0 {
		spec = `{"integratedTime":` + strconv.FormatInt(integrated, 10) + `,"sign":{"content":"` + base64.StdEncoding.EncodeToString(sig) + `"}}`
	}
	body := []byte(`{"apiVersion":"0.0.1","kind":"hashedrekord","spec":` + spec + `}`)
	tree := [][]byte{[]byte("other-entry-one"), body, []byte("other-entry-two")}
	const idx = uint64(1)
	root := mth(tree)
	return tlogEntry{
		LogIndex:          idx,
		CanonicalizedBody: body,
		InclusionProof: &rawInclusionProof{
			LogIndex: idx,
			RootHash: root,
			TreeSize: uint64(len(tree)),
			Hashes:   inclusionPath(idx, uint64(len(tree)), tree),
			Checkpoint: &struct {
				Envelope string `json:"envelope"`
			}{Envelope: makeCheckpoint(t, "rekor.weftplane.local", uint64(len(tree)), root, logPriv)},
		},
	}
}

func makeCA(t *testing.T) (caCert *x509.Certificate, caDER []byte, caKey *ecdsa.PrivateKey) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "weftplane-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err = x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	return caCert, caDER, caKey
}

func makeCAValid(t *testing.T, notBefore, notAfter time.Time) (caCert *x509.Certificate, caDER []byte, caKey *ecdsa.PrivateKey) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "weftplane-test-ca"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err = x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	return caCert, caDER, caKey
}

func makeLeaf(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, dnsName string) (leafDER []byte, leafKey *ecdsa.PrivateKey) {
	t.Helper()
	return makeLeafValid(t, ca, caKey, dnsName, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
}

// makeLeafValid issues a leaf with an explicit validity window, for
// historical-bundle (integrated signing time) cases.
func makeLeafValid(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, dnsName string, notBefore, notAfter time.Time) (leafDER []byte, leafKey *ecdsa.PrivateKey) {
	t.Helper()
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		DNSNames:     []string{dnsName},
	}
	leafDER, err = x509.CreateCertificate(rand.Reader, tmpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return leafDER, leafKey
}

func keyringOf(keys ...crypto.PublicKey) *Roots {
	return &Roots{Keyring: keys}
}

func mustStatus(t *testing.T, status string, details []byte, want string) {
	t.Helper()
	if status != want {
		t.Fatalf("status = %q, want %q (details: %s)", status, want, details)
	}
}

// --- tests ---

func TestPAE(t *testing.T) {
	got := string(PAE("t", []byte("hi")))
	if got != "DSSEv1 1 t 2 hi" {
		t.Fatalf("PAE = %q", got)
	}
	long := PAE(simpleSigningPayloadType, []byte("{}"))
	if want := "DSSEv1 48 " + simpleSigningPayloadType + " 2 {}"; string(long) != want {
		t.Fatalf("PAE = %q, want %q", long, want)
	}
}

func TestVerifyInclusionRoundTrip(t *testing.T) {
	var leaves [][]byte
	for i := 0; i < 13; i++ {
		leaves = append(leaves, []byte{byte(i)})
	}
	for size := uint64(1); size <= 13; size++ {
		root := mth(leaves[:size])
		for idx := uint64(0); idx < size; idx++ {
			proof := inclusionPath(idx, size, leaves[:size])
			got, err := verifyInclusion(leafHash(leaves[idx]), idx, size, proof)
			if err != nil {
				t.Fatalf("size %d index %d: %v", size, idx, err)
			}
			if string(got) != string(root) {
				t.Fatalf("size %d index %d: root mismatch", size, idx)
			}
		}
	}
	if _, err := verifyInclusion(leafHash(leaves[0]), 1, 1, nil); err == nil {
		t.Fatal("index out of range accepted")
	}
	if _, err := verifyInclusion(leafHash(leaves[0]), 0, 2, nil); err == nil {
		t.Fatal("empty path accepted for size 2")
	}
}

func TestVerifyCheckpointNote(t *testing.T) {
	logPub, logPriv := genEd25519(t)
	root := []byte("0123456789abcdef0123456789abcdef")
	note := makeCheckpoint(t, "rekor.weftplane.local", 42, root, logPriv)
	size, gotRoot, err := verifyCheckpoint(note, []crypto.PublicKey{logPub})
	if err != nil {
		t.Fatalf("verifyCheckpoint: %v", err)
	}
	if size != 42 || string(gotRoot) != string(root) {
		t.Fatalf("got size %d root %q", size, gotRoot)
	}

	if _, _, err := verifyCheckpoint(tamperSizeLine(note, "43"), []crypto.PublicKey{logPub}); err == nil {
		t.Fatal("tampered checkpoint accepted")
	}

	otherPub, _ := genEd25519(t)
	if _, _, err := verifyCheckpoint(note, []crypto.PublicKey{otherPub}); err == nil {
		t.Fatal("checkpoint verified under wrong key")
	}
}

func TestVerifyBundleChain(t *testing.T) {
	_, manifestDigest := testManifestDigest(t, "chain")
	payload := simpleSigning(manifestDigest)
	caCert, caDER, caKey := makeCA(t)
	leafDER, leafKey := makeLeaf(t, caCert, caKey, "publisher.example.com")
	roots := &Roots{CertPool: certPoolWith(t, caCert)}
	chain := []rawCert{{RawBytes: leafDER}, {RawBytes: caDER}}

	bundle := makeBundle(t, chain, leafKey, simpleSigningPayloadType, payload, nil)
	status, details := Verify(&Material{Bundles: [][]byte{bundle}}, manifestDigest, roots)
	mustStatus(t, status, details, StatusVerified)

	// Sign with a key that is not the chain leaf: signature must not verify.
	_, stranger := genEd25519(t)
	bundle = makeBundle(t, chain, stranger, simpleSigningPayloadType, payload, nil)
	status, details = Verify(&Material{Bundles: [][]byte{bundle}}, manifestDigest, roots)
	mustStatus(t, status, details, StatusUntrusted)

	// Payload attesting a different manifest digest.
	_, otherDigest := testManifestDigest(t, "other")
	bundle = makeBundle(t, chain, leafKey, simpleSigningPayloadType, simpleSigning(otherDigest), nil)
	status, details = Verify(&Material{Bundles: [][]byte{bundle}}, manifestDigest, roots)
	mustStatus(t, status, details, StatusUntrusted)

	// Identity allowlist: matching SAN verifies, non-matching SAN does not.
	roots.Identity = regexp.MustCompile(`publisher\.example\.com`)
	bundle = makeBundle(t, chain, leafKey, simpleSigningPayloadType, payload, nil)
	status, _ = Verify(&Material{Bundles: [][]byte{bundle}}, manifestDigest, roots)
	mustStatus(t, status, nil, StatusVerified)

	roots.Identity = regexp.MustCompile(`other\.example\.com`)
	status, _ = Verify(&Material{Bundles: [][]byte{bundle}}, manifestDigest, roots)
	mustStatus(t, status, nil, StatusUntrusted)

	// No roots configured: chain cannot be validated.
	status, _ = Verify(&Material{Bundles: [][]byte{bundle}}, manifestDigest, &Roots{})
	mustStatus(t, status, nil, StatusUntrusted)
}

func TestVerifyBundleTlog(t *testing.T) {
	logPub, logPriv := genEd25519(t)
	_, manifestDigest := testManifestDigest(t, "tlog")
	payload := simpleSigning(manifestDigest)
	caCert, caDER, caKey := makeCA(t)
	leafDER, leafKey := makeLeaf(t, caCert, caKey, "publisher.example.com")
	chain := []rawCert{{RawBytes: leafDER}, {RawBytes: caDER}}
	roots := &Roots{CertPool: certPoolWith(t, caCert), RekorKeys: []crypto.PublicKey{logPub}}
	sig := signPayload(t, leafKey, simpleSigningPayloadType, payload)

	entry := provenEntry(t, sig, 0, logPriv)

	// Proven entry binding this envelope's signature: verified.
	bundle := buildBundle(t, chain, simpleSigningPayloadType, payload, []tlogEntry{entry}, sig)
	status, details := Verify(&Material{Bundles: [][]byte{bundle}}, manifestDigest, roots)
	mustStatus(t, status, details, StatusVerified)

	// Tampered canonicalized body breaks the proof.
	bad := entry
	bad.CanonicalizedBody = []byte(`{"apiVersion":"0.0.1","kind":"hashedrekord","spec":{"tampered":true}}`)
	bundle = buildBundle(t, chain, simpleSigningPayloadType, payload, []tlogEntry{bad}, sig)
	status, _ = Verify(&Material{Bundles: [][]byte{bundle}}, manifestDigest, roots)
	mustStatus(t, status, nil, StatusUntrusted)

	// A proven entry binding a DIFFERENT signature is not evidence for
	// this envelope (tlog-binding MEDIUM).
	_, stranger := genEd25519(t)
	unbound := provenEntry(t, signPayload(t, stranger, simpleSigningPayloadType, payload), 0, logPriv)
	bundle = buildBundle(t, chain, simpleSigningPayloadType, payload, []tlogEntry{unbound}, sig)
	status, _ = Verify(&Material{Bundles: [][]byte{bundle}}, manifestDigest, roots)
	mustStatus(t, status, nil, StatusUntrusted)

	// Rekor keys configured but no tlog entries: untrusted.
	bundle = buildBundle(t, chain, simpleSigningPayloadType, payload, nil, sig)
	status, _ = Verify(&Material{Bundles: [][]byte{bundle}}, manifestDigest, roots)
	mustStatus(t, status, nil, StatusUntrusted)

	// Checkpoint tree size predating the proof.
	stale := entry
	stale.InclusionProof.TreeSize = 99
	bundle = buildBundle(t, chain, simpleSigningPayloadType, payload, []tlogEntry{stale}, sig)
	status, _ = Verify(&Material{Bundles: [][]byte{bundle}}, manifestDigest, roots)
	mustStatus(t, status, nil, StatusUntrusted)

	// Air-gapped mode (no Rekor keys): tlog checks skipped.
	bundle = buildBundle(t, chain, simpleSigningPayloadType, payload, []tlogEntry{entry}, sig)
	status, _ = Verify(&Material{Bundles: [][]byte{bundle}}, manifestDigest, &Roots{CertPool: roots.CertPool})
	mustStatus(t, status, nil, StatusVerified)
}

// TestVerifyBundleHistoricalSigningTime pins cosign parity: a leaf
// expired now but valid at the tlog integrated time verifies when Rekor
// keys gate the proof, and fails closed without them. A fabricated
// integrated time cannot rescue an invalid chain because the inclusion
// proof binds the body carrying it.
func TestVerifyBundleHistoricalSigningTime(t *testing.T) {
	_, manifestDigest := testManifestDigest(t, "historical")
	payload := simpleSigning(manifestDigest)
	logPub, logPriv := genEd25519(t)
	notBefore := time.Date(2020, 3, 1, 0, 0, 0, 0, time.UTC)
	notAfter := time.Date(2021, 3, 1, 0, 0, 0, 0, time.UTC)
	integrated := notBefore.Add(24 * time.Hour)
	caCert, caDER, caKey := makeCAValid(t, notBefore.Add(-time.Hour), notAfter.Add(time.Hour))
	leafDER, leafKey := makeLeafValid(t, caCert, caKey, "publisher.example.com", notBefore, notAfter)
	chain := []rawCert{{RawBytes: leafDER}, {RawBytes: caDER}}
	roots := &Roots{CertPool: certPoolWith(t, caCert), RekorKeys: []crypto.PublicKey{logPub}}
	sig := signPayload(t, leafKey, simpleSigningPayloadType, payload)

	entry := provenEntry(t, sig, integrated.Unix(), logPriv)

	// Expired leaf + bound entry carrying the in-validity integrated time: verified.
	bundle := buildBundle(t, chain, simpleSigningPayloadType, payload, []tlogEntry{entry}, sig)
	status, details := Verify(&Material{Bundles: [][]byte{bundle}}, manifestDigest, roots)
	mustStatus(t, status, details, StatusVerified)

	// Same bundle, air-gapped (no Rekor keys): wall-clock applies, untrusted.
	status, _ = Verify(&Material{Bundles: [][]byte{bundle}}, manifestDigest, &Roots{CertPool: roots.CertPool})
	mustStatus(t, status, nil, StatusUntrusted)

	// Fabricated integrated time: rewriting the body stale-dates the proof.
	fake := entry
	fake.CanonicalizedBody = []byte(`{"apiVersion":"0.0.1","kind":"hashedrekord","spec":{"integratedTime":` + strconv.FormatInt(notBefore.Add(48*time.Hour).Unix(), 10) + `,"sign":{"content":"` + base64.StdEncoding.EncodeToString(sig) + `"}}}`)
	bundle = buildBundle(t, chain, simpleSigningPayloadType, payload, []tlogEntry{fake}, sig)
	status, _ = Verify(&Material{Bundles: [][]byte{bundle}}, manifestDigest, roots)
	mustStatus(t, status, nil, StatusUntrusted)
}

// TestVerifyBundleTlogBinding pins the binding invariant: a multi-entry
// bundle cannot pair one entry's integrated time with another entry's
// proof. Only an entry whose proof verifies AND whose canonicalized body
// binds this envelope's signature contributes — its integrated time
// anchors chain validation.
func TestVerifyBundleTlogBinding(t *testing.T) {
	logPub, logPriv := genEd25519(t)
	_, manifestDigest := testManifestDigest(t, "binding")
	payload := simpleSigning(manifestDigest)
	notBefore := time.Date(2020, 3, 1, 0, 0, 0, 0, time.UTC)
	notAfter := time.Date(2021, 3, 1, 0, 0, 0, 0, time.UTC)
	integrated := notBefore.Add(24 * time.Hour)
	caCert, caDER, caKey := makeCAValid(t, notBefore.Add(-time.Hour), notAfter.Add(time.Hour))
	leafDER, leafKey := makeLeafValid(t, caCert, caKey, "publisher.example.com", notBefore, notAfter)
	chain := []rawCert{{RawBytes: leafDER}, {RawBytes: caDER}}
	roots := &Roots{CertPool: certPoolWith(t, caCert), RekorKeys: []crypto.PublicKey{logPub}}
	sig := signPayload(t, leafKey, simpleSigningPayloadType, payload)
	_, stranger := genEd25519(t)
	strangerSig := signPayload(t, stranger, simpleSigningPayloadType, payload)

	bound := provenEntry(t, sig, integrated.Unix(), logPriv)
	unbound := provenEntry(t, strangerSig, 0, logPriv)
	// The reported pairing: a proven unrelated entry carrying a favorable
	// time next to a time-less entry that binds our signature.
	timeCarryingUnbound := provenEntry(t, strangerSig, integrated.Unix(), logPriv)
	noTimeBound := provenEntry(t, sig, 0, logPriv)

	// The bound entry rescues the expired leaf from either position.
	for _, entries := range [][]tlogEntry{{unbound, bound}, {bound, unbound}} {
		bundle := buildBundle(t, chain, simpleSigningPayloadType, payload, entries, sig)
		status, details := Verify(&Material{Bundles: [][]byte{bundle}}, manifestDigest, roots)
		mustStatus(t, status, details, StatusVerified)
	}

	// Only the unrelated entry: untrusted despite its cryptographically
	// valid proof.
	bundle := buildBundle(t, chain, simpleSigningPayloadType, payload, []tlogEntry{unbound}, sig)
	status, _ := Verify(&Material{Bundles: [][]byte{bundle}}, manifestDigest, roots)
	mustStatus(t, status, nil, StatusUntrusted)

	// No cross-entry pairing: time from an unrelated entry must not rescue
	// a bound but time-less one.
	bundle = buildBundle(t, chain, simpleSigningPayloadType, payload, []tlogEntry{timeCarryingUnbound, noTimeBound}, sig)
	status, _ = Verify(&Material{Bundles: [][]byte{bundle}}, manifestDigest, roots)
	mustStatus(t, status, nil, StatusUntrusted)
}

func TestVerifyKeyPath(t *testing.T) {
	_, manifestDigest := testManifestDigest(t, "keypath")
	payload := simpleSigning(manifestDigest)
	pae := PAE(simpleSigningPayloadType, payload)

	edPub, edPriv := genEd25519(t)
	edSig := ed25519.Sign(edPriv, pae)
	status, details := Verify(&Material{Payloads: [][]byte{payload}, Signatures: [][]byte{edSig}},
		manifestDigest, keyringOf(edPub))
	mustStatus(t, status, details, StatusVerified)

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(pae)
	ecSig, err := ecdsa.SignASN1(rand.Reader, ecKey, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	status, _ = Verify(&Material{Payloads: [][]byte{payload}, Signatures: [][]byte{ecSig}},
		manifestDigest, keyringOf(ecKey.Public()))
	mustStatus(t, status, nil, StatusVerified)

	// Keyring without the signer's key.
	otherPub, _ := genEd25519(t)
	status, _ = Verify(&Material{Payloads: [][]byte{payload}, Signatures: [][]byte{edSig}},
		manifestDigest, keyringOf(otherPub))
	mustStatus(t, status, nil, StatusUntrusted)

	// Payload attesting a different digest: rejected before any key check.
	_, otherDigest := testManifestDigest(t, "not-this")
	status, _ = Verify(&Material{Payloads: [][]byte{simpleSigning(otherDigest)}, Signatures: [][]byte{edSig}},
		manifestDigest, keyringOf(edPub))
	mustStatus(t, status, nil, StatusUntrusted)
}

func TestVerifyUnsignedAndEmpty(t *testing.T) {
	_, manifestDigest := testManifestDigest(t, "unsigned")
	status, _ := Verify(nil, manifestDigest, &Roots{})
	mustStatus(t, status, nil, StatusUnsigned)
	status, _ = Verify(&Material{}, manifestDigest, &Roots{})
	mustStatus(t, status, nil, StatusUnsigned)
}

func TestVerifyMixedMaterialFirstGoodWins(t *testing.T) {
	_, manifestDigest := testManifestDigest(t, "mixed")
	payload := simpleSigning(manifestDigest)
	edPub, edPriv := genEd25519(t)

	// A bundle attesting a different digest, alongside a valid key-path
	// signature: the key path verifies.
	caCert, caDER, caKey := makeCA(t)
	leafDER, leafKey := makeLeaf(t, caCert, caKey, "publisher.example.com")
	badBundle := makeBundle(t, []rawCert{{RawBytes: leafDER}, {RawBytes: caDER}}, leafKey,
		simpleSigningPayloadType, simpleSigning("sha256:"+strings.Repeat("00", 32)), nil)

	goodSig := ed25519.Sign(edPriv, PAE(simpleSigningPayloadType, payload))
	status, _ := Verify(&Material{
		Bundles:    [][]byte{badBundle},
		Payloads:   [][]byte{payload},
		Signatures: [][]byte{goodSig},
	}, manifestDigest, &Roots{CertPool: certPoolWith(t, caCert), Keyring: []crypto.PublicKey{edPub}})
	mustStatus(t, status, nil, StatusVerified)
}

func certPoolWith(t *testing.T, certs ...*x509.Certificate) *x509.CertPool {
	t.Helper()
	pool := x509.NewCertPool()
	for _, c := range certs {
		pool.AddCert(c)
	}
	return pool
}
