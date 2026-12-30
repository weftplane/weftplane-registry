package verify

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

const fixedTestManifestDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func slsaStatement(predicateType string) []byte {
	return []byte(`{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"acme/weftplane/agent/demo","digest":{"sha256":"` +
		"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" + `"}}],"predicateType":"` +
		predicateType + `","predicate":{"buildDefinition":{"buildType":"https://example.com/build"}}}`)
}

func rawDSSEProvenance(t *testing.T, signer ed25519.PrivateKey, statement []byte) []byte {
	t.Helper()
	env := dsselEnvelope{
		PayloadType: "application/vnd.in-toto+json",
		Payload:     base64.StdEncoding.EncodeToString(statement),
		Signatures: []dsseSignature{{
			Sig:   base64.StdEncoding.EncodeToString(signPayload(t, signer, "application/vnd.in-toto+json", statement)),
			KeyID: "test-key",
		}},
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func bundleDSSEProvenance(t *testing.T, signer ed25519.PrivateKey, statement []byte) []byte {
	t.Helper()
	pt := "application/vnd.in-toto+json"
	b := sigstoreBundle{MediaType: bundleMediaType}
	b.VerificationMaterial.PublicKey = &rawKeyHint{ID: "test-key"}
	b.DSSEEnvelope = dsselEnvelope{
		PayloadType: pt,
		Payload:     base64.StdEncoding.EncodeToString(statement),
		Signatures: []dsseSignature{{
			Sig:   base64.StdEncoding.EncodeToString(signPayload(t, signer, pt, statement)),
			KeyID: "test-key",
		}},
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestVerifyProvenanceStatuses(t *testing.T) {
	pub, priv := genEd25519(t)
	_, otherPriv := genEd25519(t)
	roots := keyringOf(pub)
	statement := slsaStatement("https://slsa.dev/provenance/v1")

	status, details := VerifyProvenance(nil, fixedTestManifestDigest, roots)
	mustStatus(t, status, details, ProvenanceAbsent)

	status, details = VerifyProvenance([]byte("not-json"), fixedTestManifestDigest, roots)
	mustStatus(t, status, details, ProvenanceInvalid)

	status, details = VerifyProvenance(rawDSSEProvenance(t, priv, statement), fixedTestManifestDigest, nil)
	mustStatus(t, status, details, ProvenanceUntrusted)

	status, details = VerifyProvenance(rawDSSEProvenance(t, priv, statement), fixedTestManifestDigest, roots)
	mustStatus(t, status, details, ProvenanceVerified)

	status, details = VerifyProvenance(rawDSSEProvenance(t, otherPriv, statement), fixedTestManifestDigest, roots)
	mustStatus(t, status, details, ProvenanceUntrusted)

	badPredicate := slsaStatement("https://example.com/not-slsa")
	status, details = VerifyProvenance(rawDSSEProvenance(t, priv, badPredicate), fixedTestManifestDigest, roots)
	mustStatus(t, status, details, ProvenanceInvalid)

	status, details = VerifyProvenance(bundleDSSEProvenance(t, priv, statement), fixedTestManifestDigest, roots)
	mustStatus(t, status, details, ProvenanceVerified)

	status, details = VerifyProvenance(bundleDSSEProvenance(t, priv, badPredicate), fixedTestManifestDigest, roots)
	mustStatus(t, status, details, ProvenanceInvalid)

	status, details = VerifyProvenance([]byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}`), fixedTestManifestDigest, roots)
	mustStatus(t, status, details, ProvenanceInvalid)
}

func TestVerifyProvenanceAcceptsV02Predicate(t *testing.T) {
	pub, priv := genEd25519(t)
	stmt := []byte(`{"_type":"https://in-toto.io/Statement/v0.1","subject":[{"name":"x","digest":{"sha256":"` +
		"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" + `"}}],"predicateType":"https://slsa.dev/provenance/v0.2","predicate":{"builder":{"id":"x"}}}`)
	status, details := VerifyProvenance(rawDSSEProvenance(t, priv, stmt), fixedTestManifestDigest, keyringOf(pub))
	mustStatus(t, status, details, ProvenanceVerified)
}

func TestVerifyProvenanceRequiresMatchingSubjectDigest(t *testing.T) {
	pub, priv := genEd25519(t)
	roots := keyringOf(pub)
	statement := slsaStatement("https://slsa.dev/provenance/v1")
	other := "sha256:" + strings.Repeat("ff", 32)

	status, details := VerifyProvenance(rawDSSEProvenance(t, priv, statement), other, roots)
	mustStatus(t, status, details, ProvenanceInvalid)

	status, details = VerifyProvenance(bundleDSSEProvenance(t, priv, statement), other, roots)
	mustStatus(t, status, details, ProvenanceInvalid)

	status, details = VerifyProvenance(rawDSSEProvenance(t, priv, statement), "", roots)
	mustStatus(t, status, details, ProvenanceInvalid)
}

func TestVerifyProvenanceRejectsNonInTotoRawPayloadType(t *testing.T) {
	pub, priv := genEd25519(t)
	statement := slsaStatement("https://slsa.dev/provenance/v1")
	env := dsselEnvelope{
		PayloadType: "application/vnd.dev.cosign.simplesigning.v1+json",
		Payload:     base64.StdEncoding.EncodeToString(statement),
		Signatures: []dsseSignature{{
			Sig:   base64.StdEncoding.EncodeToString(signPayload(t, priv, "application/vnd.dev.cosign.simplesigning.v1+json", statement)),
			KeyID: "test-key",
		}},
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	status, details := VerifyProvenance(raw, fixedTestManifestDigest, keyringOf(pub))
	mustStatus(t, status, details, ProvenanceInvalid)
}
