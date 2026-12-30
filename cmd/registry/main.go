// Command registry serves the Weftplane Registry C2 API (§5.2).
//
// Port: default :9443 per design-registry.md §9; TLS/mTLS is config-gated
// (WEFTPLANE_TLS_CERT/KEY). The T0 chart profile overrides PORT to :8080
// with TLS off — T0 runs without the platform CA (documented delta).
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/weftplane/weftplane-registry/internal/oci"
	"github.com/weftplane/weftplane-registry/internal/registry"
	"github.com/weftplane/weftplane-registry/internal/store"
	"github.com/weftplane/weftplane-registry/internal/verify"
)

const defaultPort = "9443"

func main() {
	log := slog.New(slog.NewTextHandler(os.Stdout, nil))

	// Dev seams: memory store + memory backend until REGISTRY_DSN /
	// REGISTRY_BACKEND_URL are provisioned by the chart. The in-process
	// seams keep `go test` standalone (no T0 cluster).
	var st store.Store = store.NewMemoryStore()
	be, err := buildBackend()
	if err != nil {
		log.Error("backend configuration invalid", "err", err)
		os.Exit(1)
	}

	if dsn := os.Getenv("REGISTRY_DSN"); dsn != "" {
		// Dev DSN values carry the dev-only-not-a-secret marking; the
		// production credential arrives via the chart's secretRef.
		pg, err := store.NewPGStore(context.Background(), dsn)
		if err != nil {
			log.Error("postgres store unavailable", "err", err)
			os.Exit(1)
		}
		defer pg.Close()
		st = pg
		log.Info("postgres store connected")
	}

	maxScanAge, err := durationEnv("REGISTRY_SCAN_MAX_AGE", store.DefaultMaxScanAge)
	if err != nil {
		log.Error("invalid REGISTRY_SCAN_MAX_AGE", "err", err)
		os.Exit(1)
	}
	quotas, err := quotasFromEnv()
	if err != nil {
		log.Error("invalid quota configuration", "err", err)
		os.Exit(1)
	}
	if configurable, ok := st.(store.Configurable); ok {
		configurable.SetMaxScanAge(maxScanAge)
		configurable.SetDefaultQuotas(quotas)
	}

	srv := registry.NewServer(st, be, log)
	// Host-ful repo references (S2 H-1): defaults to the backend URL's own
	// host when the external name differs.
	srv.BackendExternalHost = os.Getenv("REGISTRY_BACKEND_EXTERNAL_HOST")
	srv.BackendKind = backendKindFromEnv(os.Getenv("REGISTRY_BACKEND_KIND"))
	srv.ScanMaxAge = maxScanAge
	if ttl, err := durationEnv("REGISTRY_SESSION_TTL", 30*time.Minute); err != nil {
		log.Error("invalid REGISTRY_SESSION_TTL", "err", err)
		os.Exit(1)
	} else {
		srv.SessionTTL = ttl
	}
	if probe, err := durationEnv("REGISTRY_PROBE_INTERVAL", 10*time.Second); err != nil {
		log.Error("invalid REGISTRY_PROBE_INTERVAL", "err", err)
		os.Exit(1)
	} else {
		srv.ProbeInterval = probe
	}
	if conc, err := intEnv("REGISTRY_HOOK_CONCURRENCY", 4); err != nil {
		log.Error("invalid REGISTRY_HOOK_CONCURRENCY", "err", err)
		os.Exit(1)
	} else {
		srv.HookConcurrency = conc
	}
	if rootsDir := strings.TrimSpace(os.Getenv("REGISTRY_VERIFICATION_ROOTS")); rootsDir != "" {
		roots, err := verify.LoadRoots(rootsDir)
		if err != nil {
			log.Error("verification roots unavailable", "dir", rootsDir, "err", err)
			os.Exit(1)
		}
		if pattern := strings.TrimSpace(os.Getenv("REGISTRY_VERIFICATION_IDENTITY")); pattern != "" {
			re, err := regexp.Compile(pattern)
			if err != nil {
				log.Error("invalid REGISTRY_VERIFICATION_IDENTITY", "err", err)
				os.Exit(1)
			}
			roots.Identity = re
		}
		srv.Verifier = roots
	}
	if scannerURL := strings.TrimSpace(os.Getenv("REGISTRY_SCANNER_URL")); scannerURL != "" {
		srv.Scanner = registry.NewHTTPScanner(scannerURL, nil)
	}
	if jobsEnabled, err := boolEnv("REGISTRY_JOBS_ENABLED", true); err != nil {
		log.Error("invalid REGISTRY_JOBS_ENABLED", "err", err)
		os.Exit(1)
	} else if jobsEnabled {
		jobs, err := jobsFromEnv(maxScanAge)
		if err != nil {
			log.Error("invalid job configuration", "err", err)
			os.Exit(1)
		}
		srv.Jobs = jobs
	}
	srv.Start()
	defer srv.Stop()

	httpSrv := &http.Server{
		Addr:              ":" + envOr("PORT", defaultPort),
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// A partial TLS pair would silently downgrade forwarded-context authz
	// headers to cleartext; refuse rather than serve plain HTTP.
	cert, key := os.Getenv("WEFTPLANE_TLS_CERT"), os.Getenv("WEFTPLANE_TLS_KEY")
	if (cert == "") != (key == "") {
		log.Error("WEFTPLANE_TLS_CERT and WEFTPLANE_TLS_KEY must be set together")
		os.Exit(1)
	}

	errCh := make(chan error, 1)
	go func() {
		if cert != "" && key != "" {
			errCh <- httpSrv.ListenAndServeTLS(cert, key)
			return
		}
		errCh <- httpSrv.ListenAndServe()
	}()

	log.Info("weftplane-registry listening", "addr", httpSrv.Addr, "backend", os.Getenv("REGISTRY_BACKEND_KIND"))

	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("server failed", "err", err)
			os.Exit(1)
		}
	case <-ctx.Done():
		log.Info("shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpSrv.Shutdown(shutdownCtx); err != nil {
			log.Error("graceful shutdown failed", "err", err)
			os.Exit(1)
		}
	}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// backendKindFromEnv maps the backend selector onto the workspace
// backend_kind CHECK domain: the in-memory dev backend is a stand-in for a
// distribution registry.
func backendKindFromEnv(kind string) string {
	kind = strings.TrimSpace(kind)
	if kind == "" || kind == "memory" {
		return "distribution"
	}
	return kind
}

func envFirst(keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

func buildBackend() (oci.Backend, error) {
	kind := os.Getenv("REGISTRY_BACKEND_KIND")
	switch kind {
	case "", "memory":
		return oci.NewMemory(), nil
	case "distribution":
		return oci.NewDistribution(envOr("REGISTRY_BACKEND_URL", "http://localhost:5000"),
			os.Getenv("REGISTRY_BACKEND_USERNAME"), os.Getenv("REGISTRY_BACKEND_PASSWORD")), nil
	case "ghcr":
		return oci.NewGHCR(envOr("REGISTRY_BACKEND_URL", "https://ghcr.io"),
			os.Getenv("REGISTRY_BACKEND_USERNAME"), os.Getenv("REGISTRY_BACKEND_PASSWORD")), nil
	case "harbor":
		baseURL := strings.TrimSpace(os.Getenv("REGISTRY_BACKEND_URL"))
		if baseURL == "" {
			return nil, errors.New("harbor backend requires REGISTRY_BACKEND_URL")
		}
		return oci.NewHarbor(baseURL, os.Getenv("REGISTRY_BACKEND_USERNAME"), os.Getenv("REGISTRY_BACKEND_PASSWORD")), nil
	case "ecr":
		baseURL := strings.TrimSpace(os.Getenv("REGISTRY_BACKEND_URL"))
		accessKey := envFirst("REGISTRY_AWS_ACCESS_KEY_ID", "AWS_ACCESS_KEY_ID")
		secretKey := envFirst("REGISTRY_AWS_SECRET_ACCESS_KEY", "AWS_SECRET_ACCESS_KEY")
		sessionToken := envFirst("REGISTRY_AWS_SESSION_TOKEN", "AWS_SESSION_TOKEN")
		if accessKey != "" || secretKey != "" {
			region := envFirst("REGISTRY_ECR_REGION", "AWS_REGION", "AWS_DEFAULT_REGION")
			if region == "" {
				return nil, errors.New("ecr backend requires REGISTRY_ECR_REGION (or AWS_REGION)")
			}
			if accessKey == "" || secretKey == "" {
				return nil, errors.New("ecr backend requires both REGISTRY_AWS_ACCESS_KEY_ID and REGISTRY_AWS_SECRET_ACCESS_KEY")
			}
			e := oci.NewECR(baseURL, region, accessKey, secretKey, sessionToken)
			if endpoint := strings.TrimSpace(os.Getenv("REGISTRY_ECR_TOKEN_ENDPOINT")); endpoint != "" {
				e.TokenEndpoint = endpoint
			}
			return e, nil
		}
		username := os.Getenv("REGISTRY_BACKEND_USERNAME")
		password := os.Getenv("REGISTRY_BACKEND_PASSWORD")
		if baseURL == "" || username == "" || password == "" {
			return nil, errors.New("ecr backend requires SigV4 credentials or REGISTRY_BACKEND_URL with username/password token")
		}
		return oci.NewECRWithToken(baseURL, username, password), nil
	default:
		return nil, fmt.Errorf("unknown REGISTRY_BACKEND_KIND %q", kind)
	}
}

func durationEnv(key string, fallback time.Duration) (time.Duration, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%s must be a positive duration, got %q", key, raw)
	}
	return d, nil
}

func intEnv(key string, fallback int) (int, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("%s must be a positive integer, got %q", key, raw)
	}
	return n, nil
}

func int64Env(key string, fallback int64) (int64, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("%s must be a positive integer, got %q", key, raw)
	}
	return n, nil
}

func boolEnv(key string, fallback bool) (bool, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	switch strings.ToLower(raw) {
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off":
		return false, nil
	default:
		return false, fmt.Errorf("%s must be a boolean, got %q", key, raw)
	}
}

func quotasFromEnv() (store.Quotas, error) {
	q := store.DefaultQuotas
	var err error
	if q.PublishesPerHour, err = intEnv("REGISTRY_QUOTA_PUBLISHES_PER_HOUR", q.PublishesPerHour); err != nil {
		return q, err
	}
	if q.MaxArtifactBytes, err = int64Env("REGISTRY_QUOTA_MAX_ARTIFACT_BYTES", q.MaxArtifactBytes); err != nil {
		return q, err
	}
	if q.MaxLayerBytes, err = int64Env("REGISTRY_QUOTA_MAX_LAYER_BYTES", q.MaxLayerBytes); err != nil {
		return q, err
	}
	if q.MaxLayers, err = intEnv("REGISTRY_QUOTA_MAX_LAYERS", q.MaxLayers); err != nil {
		return q, err
	}
	if q.MaxOpenSessions, err = intEnv("REGISTRY_QUOTA_MAX_OPEN_SESSIONS", q.MaxOpenSessions); err != nil {
		return q, err
	}
	return q, nil
}

func jobsFromEnv(maxScanAge time.Duration) (*registry.JobConfig, error) {
	cfg := &registry.JobConfig{}
	var err error
	if cfg.TickInterval, err = durationEnv("REGISTRY_JOB_TICK_INTERVAL", time.Minute); err != nil {
		return nil, err
	}
	if cfg.ExpiryInterval, err = durationEnv("REGISTRY_EXPIRY_INTERVAL", time.Hour); err != nil {
		return nil, err
	}
	if cfg.RetentionInterval, err = durationEnv("REGISTRY_RETENTION_INTERVAL", 24*time.Hour); err != nil {
		return nil, err
	}
	if cfg.ReconcileInterval, err = durationEnv("REGISTRY_RECONCILE_INTERVAL", time.Hour); err != nil {
		return nil, err
	}
	if cfg.RescanInterval, err = durationEnv("REGISTRY_RESCAN_INTERVAL", 24*time.Hour); err != nil {
		return nil, err
	}
	if cfg.AuditInterval, err = durationEnv("REGISTRY_AUDIT_INTERVAL", 7*24*time.Hour); err != nil {
		return nil, err
	}
	if cfg.RescanAge, err = durationEnv("REGISTRY_RESCAN_AGE", maxScanAge); err != nil {
		return nil, err
	}
	if cfg.ScanBudget, err = intEnv("REGISTRY_SCAN_BUDGET", 100); err != nil {
		return nil, err
	}
	return cfg, nil
}
