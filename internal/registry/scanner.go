package registry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/weftplane/weftplane-registry/internal/store"
)

// Scanner runs the Trivy scan hook for one manifest digest and returns a scan
// summary JSON object (raw Trivy reports are summarized and redacted by the
// caller before storage).
type Scanner interface {
	Scan(ctx context.Context, repo, manifestDigest string) ([]byte, error)
}

type ScannerFunc func(ctx context.Context, repo, manifestDigest string) ([]byte, error)

func (f ScannerFunc) Scan(ctx context.Context, repo, manifestDigest string) ([]byte, error) {
	return f(ctx, repo, manifestDigest)
}

// HTTPScanner posts {repo, manifestDigest} to a scanner endpoint and reads
// the scan summary from the response.
type HTTPScanner struct {
	URL    string
	Client *http.Client
}

func NewHTTPScanner(url string, client *http.Client) *HTTPScanner {
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Minute}
	}
	return &HTTPScanner{URL: strings.TrimSpace(url), Client: client}
}

func (h *HTTPScanner) Scan(ctx context.Context, repo, manifestDigest string) ([]byte, error) {
	if h.URL == "" {
		return nil, errors.New("scanner endpoint is not configured")
	}
	body, err := json.Marshal(map[string]string{
		"repo": repo, "manifestDigest": manifestDigest,
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.URL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := h.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxRawScanBytes+1))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		msg := strings.TrimSpace(string(raw[:min(len(raw), 512)]))
		return nil, fmt.Errorf("scanner returned %d: %s", resp.StatusCode, msg)
	}
	if len(raw) > maxRawScanBytes {
		return nil, errors.New("scanner response too large")
	}
	return raw, nil
}

const maxRawScanBytes = 4 << 20
const maxScanSummaryBytes = 256 << 10

var sensitiveKeyParts = []string{
	"password", "passwd", "secret", "token", "apikey", "api_key",
	"authorization", "credential", "privatekey", "private_key",
	"accesskey", "access_key", "sessiontoken", "clientsecret",
}

var urlCredentialRe = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/@\s]+@`)
var inlineSecretRe = regexp.MustCompile(`(?i)\b(password|passwd|token|secret|api[_-]?key)\b\s*([=:])\s*[^\s,;]+`)

// normalizeScanSummary enforces the stored scan_summary shape: JSON object,
// secrets redacted with markers, scanned_at normalized to UTC RFC 3339.
func normalizeScanSummary(raw []byte, now time.Time) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("empty scan summary")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return nil, fmt.Errorf("scan summary is not a JSON object")
	}
	if results, ok := obj["Results"].([]any); ok {
		obj = summarizeTrivyResults(results, obj)
	}
	red, ok := redactJSONValue(obj).(map[string]any)
	if !ok {
		return nil, errors.New("scan summary is not an object")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	scannedAt := now.UTC()
	if s, ok := red["scanned_at"].(string); ok && strings.TrimSpace(s) != "" {
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			scannedAt = t.UTC()
		} else if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
			scannedAt = t.UTC()
		}
	}
	if scannedAt.After(now.UTC().Add(store.ScanClockSkew)) {
		return nil, errors.New("scan summary scanned_at is in the future")
	}
	red["scanned_at"] = scannedAt.Format(time.RFC3339)
	out, err := json.Marshal(red)
	if err != nil {
		return nil, err
	}
	if len(out) > maxScanSummaryBytes {
		return nil, errors.New("scan summary too large")
	}
	return out, nil
}

func summarizeTrivyResults(results []any, obj map[string]any) map[string]any {
	counts := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}
	secrets, misconfigs := 0, 0
	for _, r := range results {
		rm, ok := r.(map[string]any)
		if !ok {
			continue
		}
		if vulns, ok := rm["Vulnerabilities"].([]any); ok {
			for _, v := range vulns {
				vm, ok := v.(map[string]any)
				if !ok {
					continue
				}
				sev, _ := vm["Severity"].(string)
				switch strings.ToLower(strings.TrimSpace(sev)) {
				case "critical", "high", "medium", "low":
					counts[strings.ToLower(strings.TrimSpace(sev))]++
				default:
					counts["unknown"]++
				}
			}
		}
		if ss, ok := rm["Secrets"].([]any); ok {
			secrets += len(ss)
		}
		if ms, ok := rm["Misconfigurations"].([]any); ok {
			misconfigs += len(ms)
		}
	}
	out := map[string]any{
		"critical": counts["critical"], "high": counts["high"],
		"medium": counts["medium"], "low": counts["low"], "unknown": counts["unknown"],
		"secrets": secrets, "misconfigurations": misconfigs,
	}
	for _, k := range []string{"scanned_at", "trivy_version"} {
		if v, ok := obj[k]; ok {
			out[k] = v
		}
	}
	if len(results) > 0 {
		if rm, ok := results[0].(map[string]any); ok {
			if v, ok := rm["TrivyVersion"]; ok {
				out["trivy_version"] = v
			}
		}
	}
	return out
}

func redactJSONValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			lk := strings.ToLower(k)
			if sensitiveKey(lk) || lk == "match" {
				if isCountValue(val) {
					out[k] = val
				} else {
					out[k] = "[REDACTED]"
				}
				continue
			}
			out[k] = redactJSONValue(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = redactJSONValue(item)
		}
		return out
	case string:
		return redactString(x)
	default:
		return v
	}
}

// Numeric values under sensitive-looking keys are summary counts (e.g. the
// top-level "secrets" count), not secret material.
func isCountValue(v any) bool {
	switch v.(type) {
	case int, int64, float64, json.Number:
		return true
	default:
		return false
	}
}

func sensitiveKey(lower string) bool {
	for _, part := range sensitiveKeyParts {
		if strings.Contains(lower, part) {
			return true
		}
	}
	return false
}

func redactString(s string) string {
	if strings.Contains(s, "PRIVATE KEY-----") {
		return "[REDACTED]"
	}
	s = urlCredentialRe.ReplaceAllString(s, "${1}[REDACTED]@")
	s = inlineSecretRe.ReplaceAllString(s, "${1}${2}[REDACTED]")
	if len(s) > 2048 {
		s = s[:2048] + "...[TRUNCATED]"
	}
	return s
}
