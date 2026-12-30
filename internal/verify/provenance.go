package verify

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
)

// Provenance statuses recorded in verifications.provenance_status (§6.1).
const (
	ProvenanceAbsent    = "absent"
	ProvenanceVerified  = "verified"
	ProvenanceUntrusted = "untrusted"
	ProvenanceInvalid   = "invalid"
)

// VerifyProvenance validates a provenance attachment: a raw DSSE envelope or
// sigstore bundle carrying an in-toto SLSA provenance statement. Structural,
// predicate, or subject-digest errors are invalid; signature failures or
// missing trust anchors are untrusted; an absent attachment is absent.
func VerifyProvenance(raw []byte, manifestDigest string, roots *Roots) (status string, details []byte) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return ProvenanceAbsent, detailJSON([]string{"no provenance attachment"})
	}

	var probe struct {
		PayloadType string          `json:"payloadType"`
		Payload     string          `json:"payload"`
		Signatures  []dsseSignature `json:"signatures"`
	}
	if err := json.Unmarshal(trimmed, &probe); err == nil && probe.PayloadType != "" && probe.Payload != "" {
		if !isInTotoPayloadType(probe.PayloadType) {
			return ProvenanceInvalid, detailJSON([]string{fmt.Sprintf("unsupported provenance payloadType %q", probe.PayloadType)})
		}
		payload, err := decodeDSSEPayload(probe.Payload)
		if err != nil {
			return ProvenanceInvalid, detailJSON([]string{"provenance payload is not base64"})
		}
		if reason, ok := validateProvenanceStatement(payload, manifestDigest); !ok {
			return ProvenanceInvalid, detailJSON([]string{reason})
		}
		if roots == nil || len(roots.Keyring) == 0 {
			return ProvenanceUntrusted, detailJSON([]string{"no verification keyring configured"})
		}
		env := &dsselEnvelope{PayloadType: probe.PayloadType, Payload: probe.Payload, Signatures: probe.Signatures}
		for _, key := range roots.Keyring {
			if _, err := verifyDSSE(env, key); err == nil {
				return ProvenanceVerified, detailJSON([]string{"operator keyring"})
			}
		}
		return ProvenanceUntrusted, detailJSON([]string{"provenance DSSE signature did not verify against any keyring key"})
	}

	var bundle sigstoreBundle
	if err := json.Unmarshal(trimmed, &bundle); err != nil {
		return ProvenanceInvalid, detailJSON([]string{"provenance attachment is not valid JSON"})
	}
	if bundle.MediaType == "" || bundle.DSSEEnvelope.PayloadType == "" {
		return ProvenanceInvalid, detailJSON([]string{"provenance attachment is not a DSSE envelope or sigstore bundle"})
	}
	if !bundleMediaTypes[bundle.MediaType] {
		return ProvenanceInvalid, detailJSON([]string{fmt.Sprintf("unsupported bundle mediaType %q", bundle.MediaType)})
	}
	if !isInTotoPayloadType(bundle.DSSEEnvelope.PayloadType) {
		return ProvenanceInvalid, detailJSON([]string{fmt.Sprintf("unsupported provenance payloadType %q", bundle.DSSEEnvelope.PayloadType)})
	}
	payload, err := decodeDSSEPayload(bundle.DSSEEnvelope.Payload)
	if err != nil {
		return ProvenanceInvalid, detailJSON([]string{"provenance payload is not base64"})
	}
	if reason, ok := validateProvenanceStatement(payload, manifestDigest); !ok {
		return ProvenanceInvalid, detailJSON([]string{reason})
	}
	if roots.Empty() {
		return ProvenanceUntrusted, detailJSON([]string{"no verification roots configured"})
	}
	status, note := verifyDSBEBundle(trimmed, roots, bundle.DSSEEnvelope.PayloadType, func(p []byte) (string, string) {
		if reason, ok := validateProvenanceStatement(p, manifestDigest); !ok {
			return ProvenanceInvalid, reason
		}
		return ProvenanceVerified, ""
	})
	return status, detailJSON([]string{note})
}

func isInTotoPayloadType(pt string) bool {
	base := strings.TrimSpace(strings.SplitN(pt, ";", 2)[0])
	return base == "application/vnd.in-toto+json"
}

func decodeDSSEPayload(s string) ([]byte, error) {
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.URLEncoding.DecodeString(s)
}

func validateProvenanceStatement(payload []byte, manifestDigest string) (string, bool) {
	var st struct {
		Type    string `json:"_type"`
		Subject []struct {
			Digest map[string]string `json:"digest"`
		} `json:"subject"`
		PredicateType string          `json:"predicateType"`
		Predicate     json.RawMessage `json:"predicate"`
	}
	if err := json.Unmarshal(payload, &st); err != nil {
		return "provenance payload is not valid JSON", false
	}
	switch st.Type {
	case "https://in-toto.io/Statement/v1", "https://in-toto.io/Statement/v0.1":
	default:
		return fmt.Sprintf("unsupported in-toto statement type %q", st.Type), false
	}
	switch st.PredicateType {
	case "https://slsa.dev/provenance/v1", "https://slsa.dev/provenance/v0.2", "https://slsa.dev/provenance/v0.1":
	default:
		return fmt.Sprintf("unsupported predicate type %q", st.PredicateType), false
	}
	if len(st.Subject) == 0 {
		return "provenance statement has no subject", false
	}
	if !subjectMatchesDigest(st.Subject, manifestDigest) {
		return "provenance subject digest does not match manifest digest", false
	}
	if len(st.Predicate) == 0 || string(bytes.TrimSpace(st.Predicate)) == "null" {
		return "provenance statement has no predicate", false
	}
	return "", true
}

func subjectMatchesDigest(subjects []struct {
	Digest map[string]string `json:"digest"`
}, manifestDigest string) bool {
	alg, want, ok := strings.Cut(strings.ToLower(strings.TrimSpace(manifestDigest)), ":")
	if !ok || alg == "" || want == "" {
		return false
	}
	for _, subject := range subjects {
		for key, value := range subject.Digest {
			if strings.ToLower(strings.TrimSpace(key)) != alg {
				continue
			}
			got := strings.ToLower(strings.TrimSpace(value))
			got = strings.TrimPrefix(got, alg+":")
			if got == want {
				return true
			}
		}
	}
	return false
}
