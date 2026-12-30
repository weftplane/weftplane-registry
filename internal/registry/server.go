package registry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/weftplane/weftplane-registry/internal/oci"
	"github.com/weftplane/weftplane-registry/internal/store"
	"github.com/weftplane/weftplane-registry/internal/verify"
)

// Server is the C2 surface (§5.2). Store and Backend are the seams chosen at
// startup; Verifier is nil until commit-time verification is configured.
type Server struct {
	Store   store.Store
	Backend oci.Backend
	Log     *slog.Logger
	// Verifier holds the operator-configured trust anchors (§7.1); nil
	// means bundles verify only against in-band key hints (tests).
	Verifier *verify.Roots

	// BackendExternalHost overrides the backend's self-reported external
	// host for host-ful repo references (S2 H-1); empty falls back to the
	// backend's ExternalHost.
	BackendExternalHost string

	// BackendKind is the workspace mirror's backend_kind
	// (ghcr|harbor|ecr|distribution); empty defaults to distribution.
	BackendKind string

	// ProbeInterval drives the degraded-mode health probe (§6.6); 0
	// disables the goroutine (tests flip the flag directly).
	ProbeInterval time.Duration

	// Scanner runs Trivy scans for the verification hook and curation gate.
	Scanner         Scanner
	SessionTTL      time.Duration
	ScanMaxAge      time.Duration
	HookConcurrency int
	// Jobs enables the operational sweeps when non-nil; nil disables them.
	Jobs *JobConfig

	degraded  atomic.Bool
	stopProbe chan struct{}
	jobsDone  chan struct{}
	stopOnce  sync.Once

	metrics  *Metrics
	hookOnce sync.Once
	hookSem  chan struct{}

	now func() time.Time
}

// NewServer wires a Server and starts the backend health probe.
func NewServer(st store.Store, be oci.Backend, log *slog.Logger) *Server {
	if log == nil {
		log = slog.Default()
	}
	s := &Server{
		Store:   st,
		Backend: be,
		Log:     log,
		metrics: newMetrics(),
		now:     time.Now,
	}
	return s
}

// Start launches the background probe and configured jobs; Stop terminates
// them.
func (s *Server) Start() {
	if s.ProbeInterval <= 0 {
		s.ProbeInterval = 10 * time.Second
	}
	s.stopProbe = make(chan struct{})
	stop := s.stopProbe
	go func() {
		t := time.NewTicker(s.ProbeInterval)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				if err := s.Backend.Ping(context.Background()); err != nil {
					if !s.degraded.Swap(true) {
						s.Log.Warn("oci backend down; degraded mode", "err", err)
					}
				} else if s.degraded.Swap(false) {
					s.Log.Info("oci backend recovered")
				}
			case <-stop:
				return
			}
		}
	}()
	if s.Jobs != nil {
		done := make(chan struct{})
		s.jobsDone = done
		go func() {
			defer close(done)
			s.runJobs(stop)
		}()
	}
}

const jobsShutdownTimeout = 5 * time.Second

// Stop terminates the probe and job goroutines and waits for in-flight job
// goroutines to exit (bounded by jobsShutdownTimeout).
func (s *Server) Stop() {
	s.stopOnce.Do(func() {
		if s.stopProbe != nil {
			close(s.stopProbe)
		}
		if done := s.jobsDone; done != nil {
			select {
			case <-done:
			case <-time.After(jobsShutdownTimeout):
				s.Log.Warn("registry jobs did not exit before shutdown timeout")
			}
		}
	})
}

// SetDegraded flips the flag directly (tests, operators).
func (s *Server) SetDegraded(v bool) { s.degraded.Store(v) }
func (s *Server) Degraded() bool     { return s.degraded.Load() }

func (s *Server) sessionTTL() time.Duration {
	if s.SessionTTL <= 0 {
		return 30 * time.Minute
	}
	return s.SessionTTL
}

func (s *Server) scanMaxAge() time.Duration {
	if s.ScanMaxAge <= 0 {
		return store.DefaultMaxScanAge
	}
	return s.ScanMaxAge
}

func (s *Server) acquireHook(ctx context.Context) (func(), error) {
	s.hookOnce.Do(func() {
		size := s.HookConcurrency
		if size <= 0 {
			size = 4
		}
		s.hookSem = make(chan struct{}, size)
	})
	select {
	case s.hookSem <- struct{}{}:
		return func() { <-s.hookSem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Handler returns the full C2 surface plus health endpoints.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", handleOK)
	mux.HandleFunc("GET /readyz", s.handleReady)
	mux.HandleFunc("GET /metrics", s.handleMetrics)

	mux.HandleFunc("GET /v1/search", s.handleSearch)
	mux.HandleFunc("GET /v1/artifacts/{artifactId}", s.handleArtifactDetail)
	mux.HandleFunc("GET /v1/artifacts/{artifactId}/versions", s.handleVersions)
	mux.HandleFunc("GET /v1/artifacts/{artifactId}/versions/{version}", s.handleVersionDetail)
	mux.HandleFunc("GET /v1/artifacts/{artifactId}/versions/{version}/verification", s.handleVerification)
	mux.HandleFunc("POST /v1/workspaces/{ws}/publish/sessions", s.handleSessionCreate)
	mux.HandleFunc("POST /v1/workspaces/{ws}/publish/stage", s.handleStage)
	mux.HandleFunc("GET /v1/publish/sessions/{id}", s.handleSessionGet)
	mux.HandleFunc("DELETE /v1/publish/sessions/{id}", s.handleSessionCancel)
	mux.HandleFunc("PUT /v1/publish/sessions/{id}/manifest", s.handleSessionManifest)
	mux.HandleFunc("POST /v1/publish/sessions/{id}/commit", s.handleSessionCommit)
	mux.HandleFunc("GET /v1/artifacts/{artifactId}/curation", s.handleCurationGet)
	mux.HandleFunc("POST /v1/artifacts/{artifactId}/curation", s.handleCurationPost)
	mux.HandleFunc("GET /v1/artifacts/{artifactId}/share", s.handleShareList)
	mux.HandleFunc("POST /v1/artifacts/{artifactId}/share", s.handleShareCreate)
	mux.HandleFunc("DELETE /v1/artifacts/{artifactId}/share", s.handleShareRevoke)
	mux.HandleFunc("GET /v1/resolve", s.handleResolve)
	mux.HandleFunc("POST /v1/pull-credentials", s.handlePullCredentials)
	mux.HandleFunc("GET /v1/workspaces/{ws}/quotas", s.handleQuotas)
	mux.HandleFunc("POST /v1/admin/tombstones", s.handleTombstoneCreate)
	mux.HandleFunc("GET /v1/admin/tombstones", s.handleTombstoneGet)
	mux.HandleFunc("POST /v1/admin/policy-state", s.handlePolicyState)
	mux.HandleFunc("PUT /v1/admin/workspaces/{workspaceId}", s.handleWorkspaceUpsert)

	return s.middleware(mux)
}

// statusRecorder rewrites bare 405s from the pattern mux into problem+json.
// The mux writes its text body before the middleware can intervene, so the
// recorder swallows it and the middleware emits the problem body instead.
type statusRecorder struct {
	http.ResponseWriter
	status      int
	wrote       bool
	suppress405 bool
	suppressing bool
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status, r.wrote = code, true
	if code == http.StatusMethodNotAllowed && r.suppress405 {
		r.Header().Set("Content-Type", "application/problem+json")
		r.suppressing = true
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if !r.wrote {
		r.status, r.wrote = http.StatusOK, true
	}
	// While suppressing a mux 405, any handler body is discarded and the
	// middleware writes the canonical problem+json after the handler returns.
	if r.suppressing {
		return len(b), nil
	}
	return r.ResponseWriter.Write(b)
}

// ctxKey unexported; viewers and request ids travel in context.
type ctxKey int

const (
	ctxViewer ctxKey = iota
	ctxRequestID
)

func viewerOf(r *http.Request) store.Viewer {
	v, _ := r.Context().Value(ctxViewer).(store.Viewer)
	return v
}

func requestIDOf(r *http.Request) string {
	id, _ := r.Context().Value(ctxRequestID).(string)
	return id
}

// Forwarded resolved-context headers.
const (
	hActorType    = "X-Weftplane-Actor-Type"
	hActorID      = "X-Weftplane-Actor-Id"
	hWorkspaceID  = "X-Weftplane-Workspace-Id"
	hRole         = "X-Weftplane-Role"
	hService      = "X-Weftplane-Service"
	hRequestID    = "X-Request-Id"
	hDegraded     = "X-Weftplane-Degraded"
	degradedValue = "catalog-only"
)

var validRoles = map[string]bool{
	store.RoleViewer: true, store.RoleDeployer: true, store.RolePublisher: true,
	store.RoleApprover: true, store.RoleAdmin: true, store.RoleAuditor: true,
}

// serviceAllowlist is the SPIFFE allowlist stand-in: services are
// authenticated at the mesh; the header is trusted behind it.
var serviceAllowlist = map[string]bool{"core": true, "gate": true}

func (s *Server) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, resp *http.Request) {
		rec := &statusRecorder{ResponseWriter: w, suppress405: strings.HasPrefix(resp.URL.Path, "/v1/")}
		reqID := resp.Header.Get(hRequestID)
		if reqID == "" {
			reqID = store.NewUUID()
		}
		rec.Header().Set(hRequestID, reqID)

		if s.Degraded() {
			rec.Header().Set(hDegraded, degradedValue)
		}

		var viewer store.Viewer
		role := resp.Header.Get(hRole)
		actorType := resp.Header.Get(hActorType)
		actorID := resp.Header.Get(hActorID)
		ws := resp.Header.Get(hWorkspaceID)
		svc := resp.Header.Get(hService)
		if actorType != "" || actorID != "" || ws != "" || role != "" || svc != "" {
			if actorID == "" || ws == "" || !validRoles[role] {
				writeProblem(rec, http.StatusUnauthorized, PUnauthenticated, "missing or invalid forwarded context", nil)
				return
			}
			if svc != "" && !serviceAllowlist[svc] {
				writeProblem(rec, http.StatusUnauthorized, PUnauthenticated, "unknown service identity", nil)
				return
			}
			viewer = store.Viewer{WorkspaceID: ws, Role: role, Service: svc}
			_ = actorType
		}

		ctx := context.WithValue(resp.Context(), ctxViewer, viewer)
		ctx = context.WithValue(ctx, ctxRequestID, reqID)
		next.ServeHTTP(rec, resp.WithContext(ctx))

		if rec.status == http.StatusMethodNotAllowed && rec.suppressing {
			rec.suppressing = false
			body, _ := json.Marshal(map[string]any{
				"type": PMethod, "title": titles[PMethod], "status": 405,
			})
			_, _ = rec.Write(body)
		}
	})
}

// requireAuth denies context-less requests (401 unauthenticated).
func (s *Server) requireAuth(w http.ResponseWriter, r *http.Request) (store.Viewer, bool) {
	v := viewerOf(r)
	if v.WorkspaceID == "" || v.Role == "" {
		writeProblem(w, http.StatusUnauthorized, PUnauthenticated, "forwarded context required", nil)
		return v, false
	}
	return v, true
}

// requireRole enforces the §5.2 role matrix BEFORE any existence or
// visibility evaluation — the 403 body never depends on
// artifact state.
func (s *Server) requireRole(w http.ResponseWriter, r *http.Request, roles ...string) (store.Viewer, bool) {
	v, ok := s.requireAuth(w, r)
	if !ok {
		return v, false
	}
	for _, role := range roles {
		if v.Role == role {
			return v, true
		}
	}
	writeProblem(w, http.StatusForbidden, PForbidden, "insufficient role", nil)
	return v, false
}

// requireBackendUp gates writes in degraded mode (§6.6).
func (s *Server) requireBackendUp(w http.ResponseWriter) bool {
	if s.Degraded() {
		writeProblem(w, http.StatusServiceUnavailable, PBackendDown, "oci backend unavailable; serving catalog-only", nil)
		return false
	}
	return true
}

// requireWorkspace ensures the path workspace matches the forwarded context
// (never accept a workspace that contradicts it).
func (s *Server) requireWorkspace(w http.ResponseWriter, r *http.Request, ws string) (store.Viewer, bool) {
	v, ok := s.requireAuth(w, r)
	if !ok {
		return v, false
	}
	if ws != v.WorkspaceID {
		writeProblem(w, http.StatusForbidden, PForbidden, "workspace mismatch", nil)
		return v, false
	}
	return v, true
}

func readStrictBody(r *http.Request, maxBytes int64) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > maxBytes {
		return nil, errors.New("request body too large")
	}
	return body, nil
}

func decodeStrictJSON(body []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("request body contains trailing data")
		}
		return err
	}
	return nil
}

// decodeStrict reads a JSON body with unknown-field rejection (§5.2: the
// Registry is a contract endpoint, not lenient).
func decodeStrict(r *http.Request, dst any, maxBytes int64) error {
	body, err := readStrictBody(r, maxBytes)
	if err != nil {
		return err
	}
	return decodeStrictJSON(body, dst)
}

// decodeOptional is decodeStrict but tolerates an empty body.
func decodeOptional(r *http.Request, dst any, maxBytes int64) error {
	body, err := readStrictBody(r, maxBytes)
	if err != nil {
		return err
	}
	if len(body) == 0 {
		return nil
	}
	return decodeStrictJSON(body, dst)
}

// idempotencyKey scopes the header value to the caller's workspace and the
// route so a key reused on a different endpoint or workspace cannot replay
// across them; "" when absent.
func idempotencyKey(ws string, r *http.Request) string {
	v := r.Header.Get("Idempotency-Key")
	if v == "" {
		return ""
	}
	return ws + " " + r.Method + " " + r.URL.Path + " " + v
}

// emit writes a CloudEvents-envelope event to the log sink (C11: the bus
// publisher is the deployment's event bridge; at-least-once, consumers
// idempotent on (artifact, version, event)).
func (s *Server) emit(eventType string, data map[string]any) {
	env := map[string]any{
		"specversion": "1.0",
		"type":        eventType,
		"source":      "/weftplane/registry",
		"id":          store.NewUUID(),
		"time":        s.now().UTC().Format(time.RFC3339),
		"data":        data,
	}
	raw, _ := json.Marshal(env)
	s.Log.Info("cloudevent", "event", string(raw))
}

// audit appends a registry_audit row.
func (s *Server) audit(v store.Viewer, action, subject, outcome string, detail map[string]any, requestID string) {
	var raw []byte
	if detail != nil {
		raw, _ = json.Marshal(detail)
	}
	entry := &store.AuditEntry{
		Actor:       actorOf(v),
		WorkspaceID: v.WorkspaceID,
		Action:      action,
		Subject:     subject,
		Outcome:     outcome,
		Detail:      raw,
		RequestID:   requestID,
		At:          s.now().UTC(),
	}
	if err := s.Store.AppendAudit(context.Background(), entry); err != nil {
		s.Log.Error("audit append failed", "err", err)
	}
}

func actorOf(v store.Viewer) string {
	if v.Service != "" {
		return "service:" + v.Service
	}
	return "user"
}

func handleOK(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("ok"))
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	if err := s.Backend.Ping(r.Context()); err != nil {
		writeProblem(w, http.StatusServiceUnavailable, PBackendDown, "backend ping failed", nil)
		return
	}
	handleOK(w, r)
}
