package oci

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeRegistry struct {
	t      *testing.T
	server *httptest.Server

	requireBearer bool
	username      string
	password      string
	tokenCalls    int

	mu            sync.Mutex
	blobs         map[string]map[string][]byte
	manifests     map[string]map[string][]byte
	tags          map[string]map[string]string
	uploads       int
	crossUpload   string
	uploadPutAuth string
}

func newFakeRegistry(t *testing.T, bearer bool, username, password string) *fakeRegistry {
	t.Helper()
	f := &fakeRegistry{
		t:             t,
		requireBearer: bearer,
		username:      username,
		password:      password,
		blobs:         map[string]map[string][]byte{},
		manifests:     map[string]map[string][]byte{},
		tags:          map[string]map[string]string{},
	}
	f.server = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeRegistry) serve(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/token" {
		f.serveToken(w, r)
		return
	}
	if r.URL.Path == "/v2/" {
		w.WriteHeader(http.StatusOK)
		return
	}
	if !f.authorized(w, r) {
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/v2/")
	switch {
	case strings.HasSuffix(rest, "/tags/list"):
		f.serveTags(w, strings.TrimSuffix(rest, "/tags/list"))
	case strings.Contains(rest, "/blobs/uploads/"):
		repo, id, _ := strings.Cut(rest, "/blobs/uploads/")
		f.serveUpload(w, r, repo, id)
	case strings.Contains(rest, "/blobs/"):
		repo, digest, _ := strings.Cut(rest, "/blobs/")
		f.serveBlob(w, r, repo, digest)
	case strings.Contains(rest, "/manifests/"):
		repo, ref, _ := strings.Cut(rest, "/manifests/")
		f.serveManifest(w, r, repo, ref)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeRegistry) authorized(w http.ResponseWriter, r *http.Request) bool {
	if f.requireBearer {
		if r.Header.Get("Authorization") == "Bearer fake-token" {
			return true
		}
		repo := repoFromV2Path(r.URL.Path)
		w.Header().Set("WWW-Authenticate",
			fmt.Sprintf(`Bearer realm="%s/token",service="fake-registry",scope="repository:%s:pull,push"`, f.server.URL, repo))
		w.WriteHeader(http.StatusUnauthorized)
		return false
	}
	if f.username != "" || f.password != "" {
		u, p, ok := r.BasicAuth()
		if !ok || u != f.username || p != f.password {
			w.Header().Set("WWW-Authenticate", `Basic realm="fake-registry"`)
			w.WriteHeader(http.StatusUnauthorized)
			return false
		}
	}
	return true
}

func repoFromV2Path(path string) string {
	rest := strings.TrimPrefix(path, "/v2/")
	for _, marker := range []string{"/blobs/uploads/", "/blobs/", "/manifests/", "/tags/list"} {
		if i := strings.Index(rest, marker); i >= 0 {
			return rest[:i]
		}
	}
	return rest
}

func (f *fakeRegistry) serveToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if u, p, ok := r.BasicAuth(); !ok || u != f.username || p != f.password {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if r.URL.Query().Get("scope") == "" {
		http.Error(w, "scope required", http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	f.tokenCalls++
	f.mu.Unlock()
	_ = json.NewEncoder(w).Encode(map[string]string{"token": "fake-token"})
}

func (f *fakeRegistry) serveTags(w http.ResponseWriter, repo string) {
	f.mu.Lock()
	tags := f.tags[repo]
	names := make([]string, 0, len(tags))
	for name := range tags {
		names = append(names, name)
	}
	f.mu.Unlock()
	if len(names) == 0 {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	sort.Strings(names)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"name": repo, "tags": names})
}

func (f *fakeRegistry) serveBlob(w http.ResponseWriter, r *http.Request, repo, digest string) {
	f.mu.Lock()
	content, ok := f.blobs[repo][digest]
	f.mu.Unlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Docker-Content-Digest", digest)
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(content)))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = w.Write(content)
}

func (f *fakeRegistry) serveUpload(w http.ResponseWriter, r *http.Request, repo, id string) {
	f.mu.Lock()
	f.uploadPutAuth = r.Header.Get("Authorization")
	f.mu.Unlock()
	if r.Method == http.MethodPost && id == "" {
		f.mu.Lock()
		f.uploads++
		id = fmt.Sprintf("upload-%d", f.uploads)
		loc := f.crossUpload
		if loc == "" {
			loc = "/v2/" + repo + "/blobs/uploads/" + id
		}
		f.mu.Unlock()
		w.Header().Set("Location", loc)
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if r.Method != http.MethodPut {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	digest := r.URL.Query().Get("digest")
	if digest != "sha256:"+sha256Hex(raw) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	if f.blobs[repo] == nil {
		f.blobs[repo] = map[string][]byte{}
	}
	f.blobs[repo][digest] = raw
	f.mu.Unlock()
	w.Header().Set("Docker-Content-Digest", digest)
	w.WriteHeader(http.StatusCreated)
}

func (f *fakeRegistry) serveManifest(w http.ResponseWriter, r *http.Request, repo, ref string) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		f.mu.Lock()
		digest := ref
		if !strings.HasPrefix(ref, "sha256:") {
			digest = f.tags[repo][ref]
		}
		raw, ok := f.manifests[repo][digest]
		f.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Docker-Content-Digest", digest)
		w.Header().Set("Content-Type", manifestContentType(raw))
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(raw)))
		if r.Method == http.MethodGet {
			_, _ = w.Write(raw)
		}
	case http.MethodPut:
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		digest := specDigest(raw)
		f.mu.Lock()
		if f.manifests[repo] == nil {
			f.manifests[repo] = map[string][]byte{}
		}
		if f.tags[repo] == nil {
			f.tags[repo] = map[string]string{}
		}
		if !strings.HasPrefix(ref, "sha256:") {
			if strings.HasPrefix(ref, "v") {
				if existing, ok := f.tags[repo][ref]; ok && existing != digest {
					f.mu.Unlock()
					w.WriteHeader(http.StatusConflict)
					return
				}
			}
			f.tags[repo][ref] = digest
		}
		f.manifests[repo][digest] = raw
		f.mu.Unlock()
		w.Header().Set("Docker-Content-Digest", digest)
		w.WriteHeader(http.StatusCreated)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func specDigest(raw []byte) string {
	return "sha256:" + sha256Hex(raw)
}

func TestDistributionConformanceAgainstFakeRegistry(t *testing.T) {
	f := newFakeRegistry(t, false, "", "")
	d := NewDistribution(f.server.URL, "", "")
	d.Client = f.server.Client()
	runConformance(t, d, "acme-corp")
}

func TestGHCRConformanceBearerAgainstFakeRegistry(t *testing.T) {
	f := newFakeRegistry(t, true, "gh-user", "gh-pat")
	d := NewGHCR(f.server.URL, "gh-user", "gh-pat")
	d.Client = f.server.Client()
	runConformance(t, d, "acme-corp")
	f.mu.Lock()
	putAuth := f.uploadPutAuth
	f.mu.Unlock()
	if putAuth != "Bearer fake-token" {
		t.Fatalf("upload PUT Authorization = %q, want bearer token", putAuth)
	}
}

func TestHarborConformanceAgainstFakeRegistry(t *testing.T) {
	f := newFakeRegistry(t, false, "harbor-user", "harbor-pass")
	h := NewHarbor(f.server.URL, "harbor-user", "harbor-pass")
	h.Client = f.server.Client()
	runConformance(t, h, "acme-corp")
}

func TestDistributionCrossHostUploadOmitsCredential(t *testing.T) {
	f := newFakeRegistry(t, true, "gh-user", "gh-pat")
	var mu sync.Mutex
	var gotAuth string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotAuth = r.Header.Get("Authorization")
		mu.Unlock()
		w.WriteHeader(http.StatusCreated)
	}))
	defer other.Close()
	f.mu.Lock()
	f.crossUpload = other.URL + "/upload/blob"
	f.mu.Unlock()

	d := NewGHCR(f.server.URL, "gh-user", "gh-pat")
	d.Client = f.server.Client()
	if _, err := d.PushBlob(t.Context(), "acme/weftplane/agent/cross", []byte("blob")); err != nil {
		t.Fatalf("PushBlob: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if gotAuth != "" {
		t.Fatalf("cross-host upload received Authorization %q", gotAuth)
	}
}

func TestHarborDeleteTag(t *testing.T) {
	cases := []struct {
		name       string
		status     int
		repo       string
		tag        string
		wantErr    bool
		wantNotFnd bool
		wantNoCall bool
	}{
		{name: "success", status: http.StatusNoContent, repo: "proj/team/app", tag: "channel-stable"},
		{name: "not-found", status: http.StatusNotFound, repo: "proj/team/app", tag: "channel-stable", wantErr: true, wantNotFnd: true},
		{name: "server-error", status: http.StatusBadGateway, repo: "proj/team/app", tag: "channel-stable", wantErr: true},
		{name: "version-immutable", status: http.StatusNoContent, repo: "proj/team/app", tag: "v1.0.0", wantErr: true, wantNoCall: true},
		{name: "repo-no-project", status: http.StatusNoContent, repo: "app", tag: "channel-stable", wantErr: true, wantNoCall: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var calls int
			var gotURI, gotMethod, gotUser, gotPass string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				gotURI = r.RequestURI
				gotMethod = r.Method
				gotUser, gotPass, _ = r.BasicAuth()
				w.WriteHeader(tc.status)
			}))
			defer srv.Close()
			err := NewHarbor(srv.URL+"/", "huser", "hpass").DeleteTag(context.Background(), tc.repo, tc.tag)
			if tc.wantErr {
				if err == nil {
					t.Fatal("DeleteTag succeeded, want error")
				}
				if tc.wantNotFnd && !errors.Is(err, ErrNotFound) {
					t.Fatalf("DeleteTag error = %v, want ErrNotFound", err)
				}
			} else if err != nil {
				t.Fatalf("DeleteTag: %v", err)
			}
			if tc.wantNoCall {
				if calls != 0 {
					t.Fatalf("DeleteTag made %d HTTP calls, want 0", calls)
				}
				return
			}
			if calls != 1 || gotMethod != http.MethodDelete || gotUser != "huser" || gotPass != "hpass" {
				t.Fatalf("request = calls:%d method:%s user:%s pass:%s", calls, gotMethod, gotUser, gotPass)
			}
			wantURI := "/api/v2.0/projects/proj/repositories/team%252Fapp/artifacts/" + tc.tag + "/tags/" + tc.tag
			if gotURI != wantURI {
				t.Fatalf("RequestURI = %q, want %q", gotURI, wantURI)
			}
		})
	}
}

func TestECRTokenFlowAndConformance(t *testing.T) {
	t0 := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	reg := newFakeRegistry(t, false, "AWS", "secret")
	var mu sync.Mutex
	tokenCalls := 0
	var observedDates []string
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		amzDate, err := verifyECRSigV4(r, "AKIDEXAMPLE", "secretkey", "us-east-1", "session-token")
		if err != nil {
			t.Errorf("SigV4 request invalid: %v", err)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		issued, err := time.Parse("20060102T150405Z", amzDate)
		if err != nil {
			t.Errorf("X-Amz-Date %q: %v", amzDate, err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		tokenCalls++
		observedDates = append(observedDates, amzDate)
		mu.Unlock()
		expires := issued.Add(time.Hour).UnixMilli()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"authorizationData": []map[string]any{{
				"authorizationToken": base64.StdEncoding.EncodeToString([]byte("AWS:secret")),
				"expiresAt":          expires,
				"proxyEndpoint":      reg.server.URL,
			}},
		})
	}))
	defer tokenSrv.Close()

	e := NewECR("", "us-east-1", "AKIDEXAMPLE", "secretkey", "session-token")
	e.TokenEndpoint = tokenSrv.URL + "/"
	e.Now = func() time.Time { return t0 }
	e.Client = reg.server.Client()
	runConformance(t, e, "acme-corp")
	if e.ExternalHost() != strings.TrimPrefix(reg.server.URL, "https://") {
		t.Fatalf("ExternalHost = %q", e.ExternalHost())
	}
	mu.Lock()
	if tokenCalls != 1 || len(observedDates) != 1 || observedDates[0] != "20261117T120000Z" {
		t.Fatalf("token calls = %d dates = %v, want 1 at 20261117T120000Z", tokenCalls, observedDates)
	}
	mu.Unlock()

	e.Now = func() time.Time { return t0.Add(2 * time.Hour) }
	if err := e.Ping(t.Context()); err != nil {
		t.Fatalf("Ping after token expiry: %v", err)
	}
	mu.Lock()
	if tokenCalls != 2 || observedDates[1] != "20261117T140000Z" {
		t.Fatalf("token calls after refresh = %d dates = %v, want second at 20261117T140000Z", tokenCalls, observedDates)
	}
	mu.Unlock()
}

func TestECREnsureExternalHostInitializesFromToken(t *testing.T) {
	t0 := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	tokenCalls := 0
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		tokenCalls++
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"authorizationData": []map[string]any{{
				"authorizationToken": base64.StdEncoding.EncodeToString([]byte("AWS:secret")),
				"expiresAt":          t0.Add(time.Hour).UnixMilli(),
				"proxyEndpoint":      "https://123456789012.dkr.ecr.us-east-1.amazonaws.com/",
			}},
		})
	}))
	defer tokenSrv.Close()

	e := NewECR("", "us-east-1", "AKIDEXAMPLE", "secretkey", "")
	e.TokenEndpoint = tokenSrv.URL + "/"
	e.Now = func() time.Time { return t0 }
	e.Client = tokenSrv.Client()
	if got := e.ExternalHost(); got != "" {
		t.Fatalf("ExternalHost before refresh = %q, want empty", got)
	}
	if err := e.EnsureExternalHost(t.Context()); err != nil {
		t.Fatalf("EnsureExternalHost: %v", err)
	}
	if got := e.ExternalHost(); got != "123456789012.dkr.ecr.us-east-1.amazonaws.com" {
		t.Fatalf("ExternalHost = %q, want token proxyEndpoint host", got)
	}
	if err := e.EnsureExternalHost(t.Context()); err != nil {
		t.Fatalf("second EnsureExternalHost: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if tokenCalls != 1 {
		t.Fatalf("token refresh calls = %d, want 1", tokenCalls)
	}
}

func TestECREnsureExternalHostRequiresProxyEndpoint(t *testing.T) {
	t0 := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"authorizationData": []map[string]any{{
				"authorizationToken": base64.StdEncoding.EncodeToString([]byte("AWS:secret")),
				"expiresAt":          t0.Add(time.Hour).UnixMilli(),
			}},
		})
	}))
	defer tokenSrv.Close()
	e := NewECR("", "us-east-1", "AKIDEXAMPLE", "secretkey", "")
	e.TokenEndpoint = tokenSrv.URL + "/"
	e.Now = func() time.Time { return t0 }
	e.Client = tokenSrv.Client()
	if err := e.EnsureExternalHost(t.Context()); err == nil || !strings.Contains(err.Error(), "proxy endpoint") {
		t.Fatalf("EnsureExternalHost without proxyEndpoint = %v, want error", err)
	}
	if got := e.ExternalHost(); got != "" {
		t.Fatalf("ExternalHost = %q, want empty", got)
	}
}

func TestECREnsureExternalHostRecoversAfterMissingProxyEndpoint(t *testing.T) {
	t0 := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	tokenCalls := 0
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		tokenCalls++
		call := tokenCalls
		mu.Unlock()
		auth := map[string]any{
			"authorizationToken": base64.StdEncoding.EncodeToString([]byte("AWS:secret")),
			"expiresAt":          t0.Add(time.Hour).UnixMilli(),
		}
		if call > 1 {
			auth["proxyEndpoint"] = "https://123456789012.dkr.ecr.us-east-1.amazonaws.com/"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"authorizationData": []map[string]any{auth}})
	}))
	defer tokenSrv.Close()
	e := NewECR("", "us-east-1", "AKIDEXAMPLE", "secretkey", "")
	e.TokenEndpoint = tokenSrv.URL + "/"
	e.Now = func() time.Time { return t0 }
	e.Client = tokenSrv.Client()
	if err := e.EnsureExternalHost(t.Context()); err == nil || !strings.Contains(err.Error(), "proxy endpoint") {
		t.Fatalf("first EnsureExternalHost without proxyEndpoint = %v, want error", err)
	}
	if got := e.ExternalHost(); got != "" {
		t.Fatalf("ExternalHost after failed refresh = %q, want empty", got)
	}
	if err := e.EnsureExternalHost(t.Context()); err != nil {
		t.Fatalf("second EnsureExternalHost after proxyEndpoint appears: %v", err)
	}
	if got := e.ExternalHost(); got != "123456789012.dkr.ecr.us-east-1.amazonaws.com" {
		t.Fatalf("ExternalHost = %q, want token proxyEndpoint host", got)
	}
	if err := e.EnsureExternalHost(t.Context()); err != nil {
		t.Fatalf("third EnsureExternalHost: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if tokenCalls != 2 {
		t.Fatalf("token refresh calls = %d, want 2", tokenCalls)
	}
}

func TestECRPreMintedAndErrors(t *testing.T) {
	reg := newFakeRegistry(t, false, "AWS", "secret")
	e := NewECRWithToken(reg.server.URL+"/", "AWS", "secret")
	e.Client = reg.server.Client()
	if err := e.Ping(t.Context()); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if err := e.DeleteTag(t.Context(), "acme/weftplane/agent/x", "channel-stable"); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("DeleteTag = %v, want ErrUnsupported", err)
	}
	if err := NewECR("", "us-east-1", "", "", "").Ping(t.Context()); err == nil || !strings.Contains(err.Error(), "credentials not configured") {
		t.Fatalf("unconfigured ECR = %v", err)
	}
	if err := NewECR("", "", "a", "b", "").Ping(t.Context()); err == nil || !strings.Contains(err.Error(), "region is required") {
		t.Fatalf("region-less ECR = %v", err)
	}
}

func verifyECRSigV4(r *http.Request, accessKey, secret, region, sessionToken string) (string, error) {
	if r.Method != http.MethodPost || r.Header.Get("X-Amz-Target") != ecrTokenTarget {
		return "", fmt.Errorf("method/target = %s %s", r.Method, r.Header.Get("X-Amz-Target"))
	}
	amzDate := r.Header.Get("X-Amz-Date")
	issued, err := time.Parse("20060102T150405Z", amzDate)
	if err != nil {
		return "", fmt.Errorf("X-Amz-Date = %q", amzDate)
	}
	if sessionToken != "" && r.Header.Get("X-Amz-Security-Token") != sessionToken {
		return "", errors.New("session token header mismatch")
	}
	auth := r.Header.Get("Authorization")
	const prefix = "AWS4-HMAC-SHA256 "
	if !strings.HasPrefix(auth, prefix) {
		return "", fmt.Errorf("authorization scheme: %q", auth)
	}
	var credential, signedHeaders, signature string
	for _, part := range strings.Split(strings.TrimPrefix(auth, prefix), ", ") {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			return "", fmt.Errorf("malformed auth field %q", part)
		}
		switch k {
		case "Credential":
			credential = v
		case "SignedHeaders":
			signedHeaders = v
		case "Signature":
			signature = v
		}
	}
	date := issued.UTC().Format("20060102")
	wantCred := accessKey + "/" + date + "/" + region + "/ecr/aws4_request"
	if credential != wantCred {
		return "", fmt.Errorf("credential = %q, want %q", credential, wantCred)
	}
	keys := strings.Split(signedHeaders, ";")
	required := []string{"content-type", "host", "x-amz-date", "x-amz-target"}
	if sessionToken != "" {
		required = append(required, "x-amz-security-token")
	}
	sort.Strings(required)
	if strings.Join(required, ";") != signedHeaders {
		return "", fmt.Errorf("signed headers = %q, want %q", signedHeaders, strings.Join(required, ";"))
	}
	payload, err := io.ReadAll(r.Body)
	if err != nil {
		return "", err
	}
	var canonHeaders strings.Builder
	for _, k := range keys {
		var v string
		switch k {
		case "host":
			v = r.Host
		default:
			v = r.Header.Get(k)
		}
		canonHeaders.WriteString(k + ":" + strings.TrimSpace(v) + "\n")
	}
	canonReq := strings.Join([]string{
		http.MethodPost, "/", "",
		canonHeaders.String(), signedHeaders, sha256Hex(payload),
	}, "\n")
	scope := date + "/" + region + "/ecr/aws4_request"
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256", amzDate, scope, sha256Hex([]byte(canonReq)),
	}, "\n")
	key := testHMAC(testHMAC(testHMAC(testHMAC([]byte("AWS4"+secret), date), region), "ecr"), "aws4_request")
	wantSig := hex.EncodeToString(testHMAC(key, stringToSign))
	if !hmac.Equal([]byte(signature), []byte(wantSig)) {
		return "", fmt.Errorf("signature mismatch")
	}
	return amzDate, nil
}

func testHMAC(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(data))
	return h.Sum(nil)
}
