// Command registry serves the Weftplane Registry C2 API (§5.2).
//
// Port: default :9443 per design-registry.md §9; TLS/mTLS is config-gated
// (WEFTPLANE_TLS_CERT/KEY). The T0 chart profile overrides PORT to :8080
// with TLS off — T0 runs without the platform CA (documented delta).
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/weftplane/weftplane-registry/internal/oci"
	"github.com/weftplane/weftplane-registry/internal/registry"
	"github.com/weftplane/weftplane-registry/internal/store"
)

const defaultPort = "9443"

func main() {
	log := slog.New(slog.NewTextHandler(os.Stdout, nil))

	// Dev seams: memory store + memory backend until REGISTRY_DSN /
	// REGISTRY_BACKEND_URL are provisioned by the chart. The in-process
	// seams keep `go test` standalone (no T0 cluster).
	var st store.Store = store.NewMemoryStore()
	var be oci.Backend = oci.NewMemory()
	switch os.Getenv("REGISTRY_BACKEND_KIND") {
	case "", "memory":
	case "distribution":
		be = oci.NewDistribution(envOr("REGISTRY_BACKEND_URL", "http://localhost:5000"),
			os.Getenv("REGISTRY_BACKEND_USERNAME"), os.Getenv("REGISTRY_BACKEND_PASSWORD"))
	default:
		log.Error("unknown REGISTRY_BACKEND_KIND", "kind", os.Getenv("REGISTRY_BACKEND_KIND"))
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

	srv := registry.NewServer(st, be, log)
	// Host-ful repo references (S2 H-1): defaults to the backend URL's own
	// host when the external name differs.
	srv.BackendExternalHost = os.Getenv("REGISTRY_BACKEND_EXTERNAL_HOST")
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
