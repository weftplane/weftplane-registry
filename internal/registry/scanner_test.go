package registry

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNormalizeScanSummaryTrivy(t *testing.T) {
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	raw := []byte(`{"SchemaVersion":2,"ArtifactName":"x","Results":[{"Target":"x","TrivyVersion":"0.50.0","Vulnerabilities":[{"Severity":"CRITICAL","Title":"CVE-1","Match":"secret-match"},{"Severity":"HIGH"},{"Severity":"weird"}],"Secrets":[{"Match":"s3cr3t"}],"Misconfigurations":[{},{}]}]}`)
	out, err := normalizeScanSummary(raw, now)
	if err != nil {
		t.Fatalf("normalizeScanSummary: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if got["critical"].(float64) != 1 || got["high"].(float64) != 1 || got["unknown"].(float64) != 1 {
		t.Fatalf("severity counts = %v", got)
	}
	if got["secrets"].(float64) != 1 || got["misconfigurations"].(float64) != 2 {
		t.Fatalf("secret/misconfig counts = %v", got)
	}
	if got["trivy_version"] != "0.50.0" || got["scanned_at"] != "2026-11-17T12:00:00Z" {
		t.Fatalf("metadata = %v", got)
	}
	if _, ok := got["Results"]; ok {
		t.Fatalf("raw Results retained: %v", got)
	}
	if strings.Contains(string(out), "secret-match") || strings.Contains(string(out), "s3cr3t") {
		t.Fatalf("scan summary leaked report details: %s", out)
	}
}

func TestNormalizeScanSummaryRedactsAndNormalizesTime(t *testing.T) {
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	raw := []byte(`{"password":"p@ss-secret","nested":{"api_key":"key-secret","Authorization":"Bearer auth-secret","safe":"http://user:pass@example.test/x","inline":"password=hunter2 token=tok-secret","pem":"-----BEGIN PRIVATE KEY-----\nabc","match":"match-secret","long":"` + strings.Repeat("a", 3000) + `"},"scanned_at":"2026-11-17T10:00:00+02:00"}`)
	out, err := normalizeScanSummary(raw, now)
	if err != nil {
		t.Fatalf("normalizeScanSummary: %v", err)
	}
	text := string(out)
	for _, secret := range []string{"p@ss-secret", "key-secret", "auth-secret", "user:pass", "hunter2", "tok-secret", "PRIVATE KEY-----", "match-secret"} {
		if strings.Contains(text, secret) {
			t.Errorf("redacted scan summary contains %q: %s", secret, text)
		}
	}
	if !strings.Contains(text, "[REDACTED]") || !strings.Contains(text, "[TRUNCATED]") {
		t.Errorf("missing redaction markers: %s", text)
	}
	var got map[string]any
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if got["scanned_at"] != "2026-11-17T08:00:00Z" {
		t.Errorf("scanned_at = %v, want UTC 08:00:00Z", got["scanned_at"])
	}
}

func TestNormalizeScanSummaryRejectsInvalid(t *testing.T) {
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	bigValues := make([]string, 200)
	for i := range bigValues {
		bigValues[i] = strings.Repeat("b", 3000)
	}
	big, _ := json.Marshal(map[string]any{"items": bigValues})
	cases := map[string][]byte{
		"empty":     nil,
		"malformed": []byte(`{not-json`),
		"array":     []byte(`[1,2]`),
		"null":      []byte(`null`),
		"oversized": big,
		"future":    []byte(`{"scanned_at":"` + now.Add(10*time.Minute).Format(time.RFC3339) + `"}`),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := normalizeScanSummary(raw, now); err == nil {
				t.Fatal("normalizeScanSummary accepted invalid input")
			}
		})
	}
}

func TestHTTPScanner(t *testing.T) {
	var got map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("request = %s %s", r.Method, r.Header.Get("Content-Type"))
		}
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &got)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()
	scanner := NewHTTPScanner(srv.URL, srv.Client())
	raw, err := scanner.Scan(context.Background(), "acme/weftplane/agent/x", "sha256:"+strings.Repeat("ab", 32))
	if err != nil || string(raw) != `{"status":"ok"}` {
		t.Fatalf("Scan = %q, %v", raw, err)
	}
	if got["repo"] != "acme/weftplane/agent/x" || got["manifestDigest"] != "sha256:"+strings.Repeat("ab", 32) {
		t.Fatalf("scanner request = %v", got)
	}

	if _, err := NewHTTPScanner("", nil).Scan(context.Background(), "r", "d"); err == nil {
		t.Fatal("empty scanner URL accepted")
	}
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "upstream down", http.StatusServiceUnavailable)
	}))
	defer failSrv.Close()
	_, err = NewHTTPScanner(failSrv.URL, failSrv.Client()).Scan(context.Background(), "r", "d")
	if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("scanner returned %d", http.StatusServiceUnavailable)) {
		t.Fatalf("failing scanner error = %v", err)
	}
}

func TestNormalizeScanSummaryAcceptsSkewBoundary(t *testing.T) {
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		at   time.Time
		want bool
	}{
		{now.Add(5 * time.Minute), true},
		{now.Add(5*time.Minute + time.Second), false},
	} {
		raw := []byte(`{"scanned_at":"` + tc.at.Format(time.RFC3339) + `"}`)
		_, err := normalizeScanSummary(raw, now)
		if tc.want && err != nil {
			t.Fatalf("scanned_at %s rejected: %v", tc.at, err)
		}
		if !tc.want && err == nil {
			t.Fatalf("scanned_at %s accepted beyond skew", tc.at)
		}
	}
}
