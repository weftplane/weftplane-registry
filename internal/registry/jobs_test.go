package registry

import (
	"bytes"
	"context"
	"encoding/hex"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/weftplane/weftplane-registry/internal/spec"
	"github.com/weftplane/weftplane-registry/internal/store"
)

func TestSweepExpiredSessionsAndRetention(t *testing.T) {
	e := newTestEnv(t)
	clock := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	e.setNow(func() time.Time { return clock })
	desc, _ := e.fixture(t, wsA, "expire-me", "1.0.0", "d")
	sessID, ok := e.createSessionRaw(t, wsA, "expire-me", "1.0.0", desc, nil)
	if !ok {
		t.Fatal("session create failed")
	}
	if _, err := e.st.BumpPublishUsage(context.Background(), wsA, clock); err != nil {
		t.Fatal(err)
	}

	clock = clock.Add(31 * time.Minute)
	n, err := e.srv.SweepExpiredSessions(context.Background())
	if err != nil || n != 1 {
		t.Fatalf("SweepExpiredSessions = %d, %v; want 1", n, err)
	}
	resp, body := e.do(t, http.MethodGet, "/v1/publish/sessions/"+sessID, e.as(store.RolePublisher, wsA), nil)
	if resp.StatusCode != http.StatusOK || body["session"].(map[string]any)["state"] != store.SessionExpired {
		t.Fatalf("expired session = %d: %v", resp.StatusCode, body)
	}

	clock = clock.Add(8 * 24 * time.Hour)
	res, err := e.srv.RunRetention(context.Background())
	if err != nil || res.Sessions != 1 || res.UsageWindows != 1 {
		t.Fatalf("RunRetention = %+v, %v; want 1 session and 1 usage window", res, err)
	}
	resp, _ = e.do(t, http.MethodGet, "/v1/publish/sessions/"+sessID, e.as(store.RolePublisher, wsA), nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("pruned session GET = %d, want 404", resp.StatusCode)
	}
}

func TestReconcileRepairsMissingTags(t *testing.T) {
	e := newTestEnv(t)
	digest := e.publish(t, wsA, "reconcile", "1.0.0")["digest"].(string)
	repo := spec.RepoPath("acme", spec.TypeAgent, "reconcile")
	ctx := context.Background()
	tags := []string{spec.VersionTag("1.0.0"), spec.ChannelTag("stable")}
	for _, tag := range tags {
		if err := e.backend.DeleteTag(ctx, repo, tag); err != nil {
			t.Fatalf("DeleteTag(%s): %v", tag, err)
		}
	}
	var logs bytes.Buffer
	e.srv.Log = slog.New(slog.NewTextHandler(&logs, nil))
	if err := e.srv.Reconcile(ctx); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	for _, tag := range tags {
		got, err := e.backend.ResolveTag(ctx, repo, tag)
		if err != nil || got != digest {
			t.Fatalf("ResolveTag(%s) = %s, %v; want %s", tag, got, err, digest)
		}
	}
	if !strings.Contains(logs.String(), "io.weftplane.artifact.tag.reconciled") {
		t.Fatalf("reconcile log missing tag.reconciled event:\n%s", logs.String())
	}
}

func TestRescanSweepBudgetAndHistory(t *testing.T) {
	e := newTestEnv(t)
	clock := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	e.setNow(func() time.Time { return clock })
	v1 := e.publish(t, wsA, "rescan-a", "1.0.0")
	v2 := e.publish(t, wsA, "rescan-b", "1.0.0")
	id1, id2 := v1["id"].(string), v2["id"].(string)

	var calls int
	e.srv.Scanner = ScannerFunc(func(context.Context, string, string) ([]byte, error) {
		calls++
		return []byte(`{"status":"ok"}`), nil
	})
	e.srv.Jobs = &JobConfig{ScanBudget: 1}
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		n, err := e.srv.RunRescanSweep(ctx)
		want := 1
		if i == 2 {
			want = 0
		}
		if err != nil || n != want {
			t.Fatalf("rescan sweep %d = %d, %v; want %d", i+1, n, err, want)
		}
	}
	if calls != 2 {
		t.Fatalf("scanner calls = %d, want 2", calls)
	}
	for _, pair := range []struct {
		artifactID, version string
	}{{v1["artifactId"].(string), "1.0.0"}, {v2["artifactId"].(string), "1.0.0"}} {
		_, body := e.do(t, http.MethodGet, "/v1/artifacts/"+pair.artifactID+"/versions/"+pair.version+"/verification",
			e.as(store.RoleViewer, wsA), nil)
		scan := body["scan"].(map[string]any)
		if scan["status"] != "ok" || scan["scanned_at"] != "2026-11-17T12:00:00Z" {
			t.Fatalf("rescan summary = %v", scan)
		}
	}
	if got := len(e.st.ScanHistory(id1)) + len(e.st.ScanHistory(id2)); got != 2 {
		t.Fatalf("scan history rows = %d, want 2", got)
	}

	clock = clock.Add(8 * 24 * time.Hour)
	e.srv.Jobs = &JobConfig{ScanBudget: 10}
	if n, err := e.srv.RunRescanSweep(ctx); err != nil || n != 2 {
		t.Fatalf("second rescan sweep = %d, %v; want 2", n, err)
	}
	if calls != 4 {
		t.Fatalf("scanner calls = %d, want 4", calls)
	}
	if got := len(e.st.ScanHistory(id1)) + len(e.st.ScanHistory(id2)); got != 4 {
		t.Fatalf("scan history rows after second sweep = %d, want 4", got)
	}
}

func TestRunAuditHead(t *testing.T) {
	e := newTestEnv(t)
	e.publish(t, wsA, "audit-head", "1.0.0")
	head, err := e.srv.RunAuditHead(context.Background())
	if err != nil {
		t.Fatalf("RunAuditHead: %v", err)
	}
	if _, err := hex.DecodeString(head); err != nil || len(head) != 64 {
		t.Fatalf("audit head = %q, want 64 hex chars", head)
	}
	want, err := e.st.AuditHeadHash(context.Background())
	if err != nil || head != want {
		t.Fatalf("audit head %q != store %q (%v)", head, want, err)
	}
	if len(e.st.AuditEntries()) == 0 {
		t.Fatal("expected audit rows from publish")
	}
}

func TestJobsRunRescanIndependentlyAndCancelOnStop(t *testing.T) {
	e := newTestEnv(t)
	var mu sync.Mutex
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	var countingInit atomic.Bool
	var jobClocks atomic.Int32
	clock := func() time.Time {
		if countingInit.Load() {
			jobClocks.Add(1)
		}
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	setNow := func(t time.Time) {
		mu.Lock()
		now = t
		mu.Unlock()
	}
	e.setNow(clock)
	e.publish(t, wsA, "job-rescan-independent", "1.0.0")
	desc, _ := e.fixture(t, wsA, "job-expire-independent", "1.0.0", "d")
	sessID, ok := e.createSessionRaw(t, wsA, "job-expire-independent", "1.0.0", desc, nil)
	if !ok {
		t.Fatal("session create failed")
	}

	started := make(chan struct{}, 1)
	scanReturned := make(chan struct{}, 1)
	release := make(chan struct{})
	defer close(release)
	var calls atomic.Int32
	var startOnce sync.Once
	e.srv.Scanner = ScannerFunc(func(ctx context.Context, _, _ string) ([]byte, error) {
		defer func() {
			select {
			case scanReturned <- struct{}{}:
			default:
			}
		}()
		calls.Add(1)
		startOnce.Do(func() { started <- struct{}{} })
		select {
		case <-release:
			return []byte(`{"status":"ok"}`), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	e.srv.Jobs = &JobConfig{
		TickInterval:      5 * time.Millisecond,
		ExpiryInterval:    10 * time.Millisecond,
		RetentionInterval: time.Hour,
		ReconcileInterval: time.Hour,
		RescanInterval:    10 * time.Millisecond,
		AuditInterval:     time.Hour,
		JobTimeout:        time.Second,
		RescanTimeout:     5 * time.Second,
		ScanTimeout:       5 * time.Second,
		ScanBudget:        1,
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	var stopOnce sync.Once
	closeStop := func() { stopOnce.Do(func() { close(stop) }) }
	countingInit.Store(true)
	go func() {
		e.srv.runJobs(stop)
		close(done)
	}()
	defer func() {
		closeStop()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}()
	initDeadline := time.Now().Add(2 * time.Second)
	for jobClocks.Load() < 1 {
		if time.Now().After(initDeadline) {
			t.Fatalf("job scheduler did not initialize: clock calls=%d", jobClocks.Load())
		}
		time.Sleep(time.Millisecond)
	}
	countingInit.Store(false)

	setNow(time.Date(2026, 11, 17, 12, 1, 0, 0, time.UTC))
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("rescan scanner did not start")
	}

	setNow(time.Date(2026, 11, 17, 12, 31, 0, 0, time.UTC))
	deadline := time.Now().Add(2 * time.Second)
	for {
		sess, err := e.st.GetSession(context.Background(), sessID)
		if err == nil && sess.State == store.SessionExpired {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("session not expired while rescan blocked: state=%v err=%v", sess, err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("rescan scanner calls while blocked = %d, want 1", got)
	}

	closeStop()
	select {
	case <-scanReturned:
	case <-time.After(2 * time.Second):
		t.Fatal("rescan scanner did not observe shutdown cancellation")
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("runJobs did not return after stop")
	}
}

func TestServerStopWaitsForCancelledJobs(t *testing.T) {
	e := newTestEnv(t)
	e.publish(t, wsA, "stop-wait", "1.0.0")
	e.setNow(time.Now)
	started := make(chan struct{})
	finished := make(chan struct{})
	var startOnce sync.Once
	var cancelSeen atomic.Bool
	e.srv.Scanner = ScannerFunc(func(ctx context.Context, _, _ string) ([]byte, error) {
		startOnce.Do(func() { close(started) })
		<-ctx.Done()
		cancelSeen.Store(true)
		time.Sleep(100 * time.Millisecond)
		close(finished)
		return nil, ctx.Err()
	})
	e.srv.Jobs = &JobConfig{
		TickInterval:      5 * time.Millisecond,
		ExpiryInterval:    time.Hour,
		RetentionInterval: time.Hour,
		ReconcileInterval: time.Hour,
		RescanInterval:    5 * time.Millisecond,
		AuditInterval:     time.Hour,
		JobTimeout:        5 * time.Second,
		RescanTimeout:     5 * time.Second,
		ScanTimeout:       5 * time.Second,
		ScanBudget:        1,
	}
	e.srv.Start()
	defer e.srv.Stop()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("rescan scanner did not start")
	}
	stopped := make(chan struct{})
	go func() {
		e.srv.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("Stop did not return")
	}
	select {
	case <-finished:
	default:
		t.Fatal("Stop returned before the in-flight job goroutine exited")
	}
	if !cancelSeen.Load() {
		t.Fatal("in-flight job did not observe shutdown cancellation")
	}
}

func TestJobTimeoutDefaultsAndRescanPerScanDeadline(t *testing.T) {
	cfg := (JobConfig{}).withDefaults()
	if cfg.JobTimeout != 5*time.Minute {
		t.Fatalf("JobTimeout = %v, want 5m", cfg.JobTimeout)
	}
	if cfg.ScanTimeout <= 0 {
		t.Fatalf("ScanTimeout = %v, want positive", cfg.ScanTimeout)
	}
	if cfg.RescanTimeout < time.Duration(cfg.ScanBudget)*cfg.ScanTimeout {
		t.Fatalf("RescanTimeout = %v, want >= ScanBudget*ScanTimeout", cfg.RescanTimeout)
	}
	if custom := (JobConfig{ScanBudget: 3, ScanTimeout: time.Second, RescanTimeout: time.Hour}).withDefaults(); custom.RescanTimeout != time.Hour {
		t.Fatalf("explicit RescanTimeout = %v, want 1h", custom.RescanTimeout)
	}

	e := newTestEnv(t)
	clock := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	e.setNow(func() time.Time { return clock })
	e.publish(t, wsA, "timeout-a", "1.0.0")
	e.publish(t, wsA, "timeout-b", "1.0.0")
	calls := 0
	e.srv.Scanner = ScannerFunc(func(ctx context.Context, _ string, _ string) ([]byte, error) {
		calls++
		if _, ok := ctx.Deadline(); !ok {
			t.Fatalf("rescan scan %d missing per-scan deadline", calls)
		}
		if calls == 1 {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return []byte(`{"status":"ok"}`), nil
	})
	e.srv.Jobs = &JobConfig{ScanBudget: 10, ScanTimeout: 40 * time.Millisecond}
	n, err := e.srv.RunRescanSweep(context.Background())
	if err != nil || n != 1 || calls != 2 {
		t.Fatalf("RunRescanSweep = %d, %v (calls=%d), want 1 scanned after per-scan timeout", n, err, calls)
	}
}
