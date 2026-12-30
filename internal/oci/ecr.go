package oci

import (
	"bytes"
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
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/weftplane/weftplane-registry/internal/spec"
)

const ecrTokenTarget = "AmazonEC2ContainerRegistry_V20150921.GetAuthorizationToken"

// ECR is the AWS Elastic Container Registry adapter. It speaks the OCI
// distribution protocol through an embedded Distribution and refreshes the
// short-lived registry token via SigV4 GetAuthorizationToken. ECR has no
// tag-only delete API, so DeleteTag fails closed with ErrUnsupported.
type ECR struct {
	BaseURL         string
	Region          string
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	TokenEndpoint   string
	Client          *http.Client
	// Now is injectable for tests; nil means time.Now.
	Now func() time.Time

	mu           sync.Mutex
	dist         *Distribution
	distClient   *http.Client
	username     string
	password     string
	tokenExpires time.Time
	hasToken     bool
}

const ecrTokenSkew = 5 * time.Minute

func NewECR(baseURL, region, accessKeyID, secretAccessKey, sessionToken string) *ECR {
	return &ECR{
		BaseURL:         strings.TrimSuffix(strings.TrimSpace(baseURL), "/"),
		Region:          strings.TrimSpace(region),
		AccessKeyID:     accessKeyID,
		SecretAccessKey: secretAccessKey,
		SessionToken:    sessionToken,
		TokenEndpoint:   defaultECRTokenEndpoint(region),
		Client:          &http.Client{Timeout: 30 * time.Second},
		Now:             time.Now,
	}
}

// NewECRWithToken builds an ECR adapter from a pre-minted registry
// username/password (for example a token supplied by CI or an air-gapped
// mirror).
func NewECRWithToken(baseURL, username, password string) *ECR {
	e := &ECR{
		BaseURL:      strings.TrimSuffix(strings.TrimSpace(baseURL), "/"),
		Client:       &http.Client{Timeout: 30 * time.Second},
		username:     username,
		password:     password,
		hasToken:     true,
		tokenExpires: time.Time{},
		Now:          time.Now,
	}
	return e
}

func defaultECRTokenEndpoint(region string) string {
	region = strings.TrimSpace(region)
	if region == "" {
		return ""
	}
	return "https://api.ecr." + region + ".amazonaws.com/"
}

func (e *ECR) clock() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e *ECR) ensureTokenLocked(ctx context.Context) error {
	if e.hasToken && (e.tokenExpires.IsZero() || e.clock().Add(ecrTokenSkew).Before(e.tokenExpires)) {
		return nil
	}
	if e.AccessKeyID == "" || e.SecretAccessKey == "" {
		if e.username != "" || e.password != "" {
			e.hasToken = true
			return nil
		}
		return errors.New("ECR credentials not configured")
	}
	if e.Region == "" {
		return errors.New("ECR region is required")
	}
	endpoint := e.TokenEndpoint
	if endpoint == "" {
		endpoint = defaultECRTokenEndpoint(e.Region)
	}
	auth, err := e.fetchToken(ctx, endpoint)
	if err != nil {
		return err
	}
	decoded, err := base64.StdEncoding.DecodeString(auth.AuthorizationToken)
	if err != nil {
		return fmt.Errorf("ECR authorization token is not base64: %w", err)
	}
	username, password, ok := strings.Cut(string(decoded), ":")
	if !ok {
		return errors.New("ECR authorization token is not user:password")
	}
	if e.BaseURL == "" {
		proxy := strings.TrimSpace(auth.ProxyEndpoint)
		if proxy == "" {
			return errors.New("ECR proxy endpoint unavailable")
		}
		parsed, perr := url.Parse(strings.TrimSuffix(proxy, "/"))
		if perr != nil || parsed.Host == "" {
			return errors.New("ECR proxy endpoint unavailable")
		}
		e.BaseURL = strings.TrimSuffix(proxy, "/")
	}
	e.username, e.password = username, password
	if exp := parseECRExpiry(auth.ExpiresAt); exp > 0 {
		e.tokenExpires = time.Unix(exp, 0).UTC()
	} else {
		e.tokenExpires = e.clock().Add(10 * time.Minute)
	}
	e.hasToken = true
	return nil
}

type ecrAuthorizationData struct {
	AuthorizationToken string          `json:"authorizationToken"`
	ExpiresAt          json.RawMessage `json:"expiresAt"`
	ProxyEndpoint      string          `json:"proxyEndpoint"`
}

func (e *ECR) fetchToken(ctx context.Context, endpoint string) (*ecrAuthorizationData, error) {
	payload := []byte("{}")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	amzDate := e.clock().UTC().Format("20060102T150405Z")
	date := amzDate[:8]
	bodyHash := sha256Hex(payload)

	canonicalURI := "/"
	canonicalQuery := ""
	host := ""
	if u, perr := url.Parse(endpoint); perr == nil {
		if u.EscapedPath() != "" {
			canonicalURI = u.EscapedPath()
		}
		canonicalQuery = u.Query().Encode()
		host = u.Host
	}
	headers := map[string]string{
		"content-type": "application/x-amz-json-1.0",
		"host":         host,
		"x-amz-date":   amzDate,
		"x-amz-target": ecrTokenTarget,
	}
	if e.SessionToken != "" {
		headers["x-amz-security-token"] = e.SessionToken
	}
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var canonicalHeaders strings.Builder
	for _, k := range keys {
		canonicalHeaders.WriteString(k)
		canonicalHeaders.WriteByte(':')
		canonicalHeaders.WriteString(strings.TrimSpace(headers[k]))
		canonicalHeaders.WriteByte('\n')
	}
	signedHeaders := strings.Join(keys, ";")
	canonicalRequest := strings.Join([]string{
		http.MethodPost, canonicalURI, canonicalQuery,
		canonicalHeaders.String(), signedHeaders, bodyHash,
	}, "\n")
	scope := date + "/" + e.Region + "/ecr/aws4_request"
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256", amzDate, scope, sha256Hex([]byte(canonicalRequest)),
	}, "\n")
	signingKey := awsSigningKey(e.SecretAccessKey, date, e.Region, "ecr")
	signature := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))
	authorization := fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		e.AccessKeyID, scope, signedHeaders, signature)

	req.Header.Set("Content-Type", "application/x-amz-json-1.0")
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Target", ecrTokenTarget)
	if e.SessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", e.SessionToken)
	}
	req.Header.Set("Authorization", authorization)

	client := e.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ECR GetAuthorizationToken returned %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var decoded struct {
		AuthorizationData []ecrAuthorizationData `json:"authorizationData"`
		Message           string                 `json:"message"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return nil, fmt.Errorf("ECR GetAuthorizationToken response invalid: %w", err)
	}
	if len(decoded.AuthorizationData) == 0 {
		return nil, errors.New("ECR GetAuthorizationToken returned no authorizationData")
	}
	return &decoded.AuthorizationData[0], nil
}

func parseECRExpiry(raw json.RawMessage) int64 {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return 0
	}
	var num float64
	if err := json.Unmarshal(raw, &num); err == nil {
		n := int64(num)
		if n > 1e11 {
			n /= 1000
		}
		return n
	}
	var str string
	if err := json.Unmarshal(raw, &str); err == nil {
		if n, err := strconv.ParseInt(str, 10, 64); err == nil {
			if n > 1e11 {
				n /= 1000
			}
			return n
		}
		if t, err := time.Parse(time.RFC3339, str); err == nil {
			return t.Unix()
		}
	}
	return 0
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}

func awsSigningKey(secret, date, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secret), []byte(date))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	return hmacSHA256(kService, []byte("aws4_request"))
}

func (e *ECR) withDist(ctx context.Context, fn func(*Distribution) error) error {
	e.mu.Lock()
	if err := e.ensureTokenLocked(ctx); err != nil {
		e.mu.Unlock()
		return err
	}
	baseURL := strings.TrimSuffix(e.BaseURL, "/")
	d := e.dist
	if d == nil || d.BaseURL != baseURL || d.Username != e.username || d.Password != e.password || e.distClient != e.Client {
		d = NewDistribution(baseURL, e.username, e.password)
		if e.Client != nil {
			d.Client = e.Client
		}
		e.dist = d
		e.distClient = e.Client
	}
	e.mu.Unlock()
	return fn(d)
}

func (e *ECR) ExternalHost() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	u, err := url.Parse(e.BaseURL)
	if err != nil {
		return ""
	}
	return u.Host
}

// EnsureExternalHost refreshes the ECR token when BaseURL (derived from the
// token response proxyEndpoint) is not yet known.
func (e *ECR) EnsureExternalHost(ctx context.Context) error {
	if e.ExternalHost() != "" {
		return nil
	}
	if err := e.withDist(ctx, func(*Distribution) error { return nil }); err != nil {
		return err
	}
	if e.ExternalHost() == "" {
		return errors.New("ECR proxy endpoint unavailable")
	}
	return nil
}

func (e *ECR) Ping(ctx context.Context) error {
	return e.withDist(ctx, func(d *Distribution) error { return d.Ping(ctx) })
}

func (e *ECR) RepoExists(ctx context.Context, repo string) (bool, error) {
	var out bool
	err := e.withDist(ctx, func(d *Distribution) error {
		var err error
		out, err = d.RepoExists(ctx, repo)
		return err
	})
	return out, err
}

func (e *ECR) PushBlob(ctx context.Context, repo string, content []byte) (string, error) {
	var out string
	err := e.withDist(ctx, func(d *Distribution) error {
		var err error
		out, err = d.PushBlob(ctx, repo, content)
		return err
	})
	return out, err
}

func (e *ECR) PushManifest(ctx context.Context, repo, tag string, m *spec.OCIManifest) (string, error) {
	var out string
	err := e.withDist(ctx, func(d *Distribution) error {
		var err error
		out, err = d.PushManifest(ctx, repo, tag, m)
		return err
	})
	return out, err
}

func (e *ECR) PushManifestBytes(ctx context.Context, repo, tag string, raw []byte) (string, error) {
	var out string
	err := e.withDist(ctx, func(d *Distribution) error {
		var err error
		out, err = d.PushManifestBytes(ctx, repo, tag, raw)
		return err
	})
	return out, err
}

func (e *ECR) Retag(ctx context.Context, repo, tag, ref string) (string, error) {
	var out string
	err := e.withDist(ctx, func(d *Distribution) error {
		var err error
		out, err = d.Retag(ctx, repo, tag, ref)
		return err
	})
	return out, err
}

func (e *ECR) PullManifest(ctx context.Context, repo, ref string) (*spec.OCIManifest, string, error) {
	var mf *spec.OCIManifest
	var digest string
	err := e.withDist(ctx, func(d *Distribution) error {
		var err error
		mf, digest, err = d.PullManifest(ctx, repo, ref)
		return err
	})
	return mf, digest, err
}

func (e *ECR) PullBlob(ctx context.Context, repo, digest string) ([]byte, error) {
	var out []byte
	err := e.withDist(ctx, func(d *Distribution) error {
		var err error
		out, err = d.PullBlob(ctx, repo, digest)
		return err
	})
	return out, err
}

func (e *ECR) BlobExists(ctx context.Context, repo, digest string) (bool, error) {
	var out bool
	err := e.withDist(ctx, func(d *Distribution) error {
		var err error
		out, err = d.BlobExists(ctx, repo, digest)
		return err
	})
	return out, err
}

func (e *ECR) ResolveTag(ctx context.Context, repo, tag string) (string, error) {
	var out string
	err := e.withDist(ctx, func(d *Distribution) error {
		var err error
		out, err = d.ResolveTag(ctx, repo, tag)
		return err
	})
	return out, err
}

// DeleteTag is unsupported: ECR's BatchDeleteImage removes an image and all
// of its tags, which would violate tag-only channel semantics (§3.2).
func (e *ECR) DeleteTag(_ context.Context, _, _ string) error {
	return ErrUnsupported
}

func (e *ECR) FindSignature(ctx context.Context, repo, manifestDigest string) ([][]byte, bool, error) {
	var bundles [][]byte
	var found bool
	err := e.withDist(ctx, func(d *Distribution) error {
		var err error
		bundles, found, err = d.FindSignature(ctx, repo, manifestDigest)
		return err
	})
	return bundles, found, err
}

func (e *ECR) FindAttachments(ctx context.Context, repo, manifestDigest string) ([]Attachment, error) {
	var out []Attachment
	err := e.withDist(ctx, func(d *Distribution) error {
		var err error
		out, err = d.FindAttachments(ctx, repo, manifestDigest)
		return err
	})
	return out, err
}
