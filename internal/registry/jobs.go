package registry

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/weftplane/weftplane-registry/internal/oci"
	"github.com/weftplane/weftplane-registry/internal/spec"
	"github.com/weftplane/weftplane-registry/internal/store"
)

// JobConfig controls the operational sweeps (§6.5, §7.2, §9). Zero values
// take the documented defaults.
type JobConfig struct {
	TickInterval      time.Duration
	ExpiryInterval    time.Duration
	RetentionInterval time.Duration
	ReconcileInterval time.Duration
	RescanInterval    time.Duration
	AuditInterval     time.Duration
	RescanAge         time.Duration
	ScanBudget        int
	// JobTimeout bounds each operational sweep except rescan; RescanTimeout
	// bounds the whole rescan sweep and ScanTimeout bounds each scan target.
	JobTimeout    time.Duration
	RescanTimeout time.Duration
	ScanTimeout   time.Duration
}

func (c JobConfig) withDefaults() JobConfig {
	if c.TickInterval <= 0 {
		c.TickInterval = time.Minute
	}
	if c.ExpiryInterval <= 0 {
		c.ExpiryInterval = time.Hour
	}
	if c.RetentionInterval <= 0 {
		c.RetentionInterval = 24 * time.Hour
	}
	if c.ReconcileInterval <= 0 {
		c.ReconcileInterval = time.Hour
	}
	if c.RescanInterval <= 0 {
		c.RescanInterval = 24 * time.Hour
	}
	if c.AuditInterval <= 0 {
		c.AuditInterval = 7 * 24 * time.Hour
	}
	if c.RescanAge <= 0 {
		c.RescanAge = store.DefaultMaxScanAge
	}
	if c.ScanBudget <= 0 {
		c.ScanBudget = 100
	}
	if c.JobTimeout <= 0 {
		c.JobTimeout = 5 * time.Minute
	}
	if c.ScanTimeout <= 0 {
		c.ScanTimeout = 2 * time.Minute
	}
	if c.RescanTimeout <= 0 {
		c.RescanTimeout = time.Duration(c.ScanBudget)*c.ScanTimeout + c.JobTimeout
	}
	return c
}

func (s *Server) configuredJobs() JobConfig {
	if s.Jobs == nil {
		return JobConfig{}.withDefaults()
	}
	return s.Jobs.withDefaults()
}

func (s *Server) runJobs(stop <-chan struct{}) {
	cfg := s.configuredJobs()
	ctx, cancel := context.WithCancel(context.Background())
	watchDone := make(chan struct{})
	go func() {
		select {
		case <-stop:
			cancel()
		case <-watchDone:
		}
	}()
	defer close(watchDone)
	defer cancel()

	type scheduledJob struct {
		name    string
		every   time.Duration
		timeout time.Duration
		fn      func(context.Context) error
	}
	jobs := []scheduledJob{
		{"expiry", cfg.ExpiryInterval, cfg.JobTimeout, func(ctx context.Context) error {
			_, err := s.SweepExpiredSessions(ctx)
			return err
		}},
		{"retention", cfg.RetentionInterval, cfg.JobTimeout, func(ctx context.Context) error {
			_, err := s.RunRetention(ctx)
			return err
		}},
		{"reconcile", cfg.ReconcileInterval, cfg.JobTimeout, s.Reconcile},
		{"rescan", cfg.RescanInterval, cfg.RescanTimeout, func(ctx context.Context) error {
			_, err := s.RunRescanSweep(ctx)
			return err
		}},
		{"audit", cfg.AuditInterval, cfg.JobTimeout, func(ctx context.Context) error {
			_, err := s.RunAuditHead(ctx)
			return err
		}},
	}

	base := s.now()
	var wg sync.WaitGroup
	for _, job := range jobs {
		wg.Add(1)
		go func(job scheduledJob) {
			defer wg.Done()
			next := base.Add(job.every)
			ticker := time.NewTicker(cfg.TickInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					t := s.now()
					if t.Before(next) {
						continue
					}
					next = t.Add(job.every)
					jobCtx, jobCancel := context.WithTimeout(ctx, job.timeout)
					err := job.fn(jobCtx)
					jobCancel()
					if err != nil && !errors.Is(err, context.Canceled) {
						s.Log.Error("registry job failed", "job", job.name, "err", err)
					}
				}
			}
		}(job)
	}
	wg.Wait()
}

// SweepExpiredSessions marks sessions past expires_at as expired (§7.2).
func (s *Server) SweepExpiredSessions(ctx context.Context) (int, error) {
	n, err := s.Store.ExpireSessions(ctx, s.now().UTC())
	if err != nil {
		return 0, err
	}
	if n > 0 {
		s.Log.Info("expired publish sessions", "count", n)
	}
	return n, nil
}

// RunRetention prunes failed/expired sessions older than 7d and publish
// usage windows older than 48h (§6.5).
func (s *Server) RunRetention(ctx context.Context) (store.RetentionResult, error) {
	res, err := s.Store.PruneRetention(ctx, s.now().UTC())
	if err != nil {
		return res, err
	}
	s.Log.Info("retention prune complete", "sessions", res.Sessions, "usageWindows", res.UsageWindows)
	return res, nil
}

// Reconcile expires stale sessions and repairs missing OCI tags for the
// latest committed session of each tag (§6.5, §6.1 step 9 crash window).
func (s *Server) Reconcile(ctx context.Context) error {
	if _, err := s.SweepExpiredSessions(ctx); err != nil {
		return err
	}
	sessions, err := s.Store.ListCommittedSessions(ctx, 1000)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	var firstErr error
	for i := range sessions {
		sess := &sessions[i]
		if sess.ManifestDigest == "" {
			continue
		}
		t, name, err := splitArtifactKey(sess.ArtifactKey)
		if err != nil {
			continue
		}
		ws, err := s.Store.GetWorkspace(ctx, sess.WorkspaceID)
		if err != nil {
			s.Log.Warn("reconcile workspace mapping missing", "workspaceId", sess.WorkspaceID, "err", err)
			continue
		}
		repo := spec.RepoPath(ws.BackendNS, t, name)
		tags := []struct{ tag, digest string }{{spec.VersionTag(sess.Version), sess.ManifestDigest}}
		var report publishReport
		_ = json.Unmarshal(sess.ValidationReport, &report)
		for _, c := range report.Channels {
			tags = append(tags, struct{ tag, digest string }{spec.ChannelTag(c), sess.ManifestDigest})
		}
		for _, tg := range tags {
			key := repo + "\x00" + tg.tag
			if seen[key] {
				continue
			}
			seen[key] = true
			got, err := s.Backend.ResolveTag(ctx, repo, tg.tag)
			switch {
			case errors.Is(err, oci.ErrNotFound):
				if _, rerr := s.Backend.Retag(ctx, repo, tg.tag, tg.digest); rerr != nil {
					s.Log.Error("reconcile tag repair failed", "repo", repo, "tag", tg.tag, "err", rerr)
					if firstErr == nil {
						firstErr = rerr
					}
					continue
				}
				s.Log.Info("reconcile repaired missing tag", "repo", repo, "tag", tg.tag)
				s.emit("io.weftplane.artifact.tag.reconciled", map[string]any{
					"repo": s.externalRepo(repo), "tag": tg.tag, "digest": tg.digest, "sessionId": sess.ID,
				})
			case err != nil:
				s.Log.Error("reconcile tag lookup failed", "repo", repo, "tag", tg.tag, "err", err)
				if firstErr == nil {
					firstErr = err
				}
			case got != tg.digest:
				s.Log.Warn("reconcile tag drift", "repo", repo, "tag", tg.tag, "want", tg.digest, "got", got)
			}
		}
	}
	return firstErr
}

func (s *Server) systemViewer(workspaceID string) store.Viewer {
	return store.Viewer{WorkspaceID: workspaceID, Role: store.RoleAdmin, Service: "core"}
}

// RunRescanSweep refreshes missing or stale scan summaries up to the
// configured nightly scan budget (§6.1, §9).
func (s *Server) RunRescanSweep(ctx context.Context) (int, error) {
	if s.Scanner == nil {
		return 0, nil
	}
	cfg := s.configuredJobs()
	olderThan := s.now().UTC().Add(-cfg.RescanAge)
	targets, err := s.Store.ListStaleVerifications(ctx, olderThan, cfg.ScanBudget)
	if err != nil {
		return 0, err
	}
	scanned := 0
	for _, target := range targets {
		if err := ctx.Err(); err != nil {
			return scanned, err
		}
		ws, err := s.Store.GetWorkspace(ctx, target.WorkspaceID)
		if err != nil {
			s.Log.Warn("rescan workspace mapping missing", "workspaceId", target.WorkspaceID, "err", err)
			continue
		}
		repo := spec.RepoPath(ws.BackendNS, target.Type, target.Name)
		viewer := s.systemViewer(target.WorkspaceID)
		existing, err := s.Store.GetVerification(ctx, viewer, target.VersionID)
		if err != nil {
			s.Log.Warn("rescan verification read failed", "versionId", target.VersionID, "err", err)
			continue
		}
		scanCtx, cancel := context.WithTimeout(ctx, cfg.ScanTimeout)
		summary, err := s.scanNormalized(scanCtx, repo, target.Digest, s.now())
		cancel()
		if err != nil {
			s.Log.Warn("rescan failed", "versionId", target.VersionID, "err", err)
			continue
		}
		rec := *existing
		rec.VersionID = target.VersionID
		rec.ScanSummary = summary
		if rec.CosignStatus == "" {
			rec.CosignStatus = store.CosignUnsigned
		}
		if rec.ProvenanceStatus == "" {
			rec.ProvenanceStatus = store.ProvenanceAbsent
		}
		rec.VerifiedAt = s.now().UTC()
		if err := s.Store.UpsertVerification(ctx, &rec); err != nil {
			s.Log.Warn("rescan verification upsert failed", "versionId", target.VersionID, "err", err)
			continue
		}
		scanned++
		s.emit("io.weftplane.artifact.verification.updated", map[string]any{
			"versionId": target.VersionID, "scanRefreshed": true,
		})
	}
	if scanned > 0 {
		s.Log.Info("rescan sweep complete", "scanned", scanned)
	}
	return scanned, nil
}

// RunAuditHead computes the audit head hash for the operator sink.
func (s *Server) RunAuditHead(ctx context.Context) (string, error) {
	hash, err := s.Store.AuditHeadHash(ctx)
	if err != nil {
		return "", err
	}
	s.Log.Info("registry audit head hash", "hash", hash)
	return hash, nil
}
