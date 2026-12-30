package registry

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var searchBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

type searchHistogram struct {
	buckets []uint64
	count   uint64
	sum     float64
}

// Metrics holds process-local counters for the §9 metric names.
type Metrics struct {
	mu           sync.Mutex
	search       map[string]*searchHistogram
	quotas       map[string]float64
	verification map[string]float64
	sessionState map[string]int
}

func newMetrics() *Metrics {
	return &Metrics{
		search:       map[string]*searchHistogram{},
		quotas:       map[string]float64{},
		verification: map[string]float64{},
		sessionState: map[string]int{},
	}
}

func (m *Metrics) observeSearch(d time.Duration, outcome string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	h := m.search[outcome]
	if h == nil {
		h = &searchHistogram{buckets: make([]uint64, len(searchBuckets))}
		m.search[outcome] = h
	}
	sec := d.Seconds()
	h.count++
	h.sum += sec
	for i, b := range searchBuckets {
		if sec <= b {
			h.buckets[i]++
		}
	}
}

func (m *Metrics) incQuota(key string) {
	m.mu.Lock()
	m.quotas[key]++
	m.mu.Unlock()
}

func (m *Metrics) incVerification(status string) {
	m.mu.Lock()
	m.verification[status]++
	m.mu.Unlock()
}

func (m *Metrics) noteSessionState(state string, delta int) {
	m.mu.Lock()
	m.sessionState[state] += delta
	m.mu.Unlock()
}

type sessionStateCounter interface {
	SessionStateCounts(ctx context.Context) (map[string]int, error)
}

var sessionStates = []string{
	"validating", "validated", "committed", "failed", "expired",
}

func (s *Server) sessionStateCounts() map[string]int {
	counts := make(map[string]int, len(sessionStates))
	for _, st := range sessionStates {
		counts[st] = 0
	}
	if c, ok := s.Store.(sessionStateCounter); ok {
		if got, err := c.SessionStateCounts(context.Background()); err == nil {
			for k, v := range got {
				counts[k] = v
			}
			return counts
		}
	}
	s.metrics.mu.Lock()
	for k, v := range s.metrics.sessionState {
		counts[k] = v
	}
	s.metrics.mu.Unlock()
	return counts
}

// MetricsText renders the Prometheus text exposition for this process.
func (s *Server) MetricsText() string {
	var b strings.Builder
	s.metrics.mu.Lock()
	search := make(map[string]searchHistogram, len(s.metrics.search))
	for k, h := range s.metrics.search {
		copied := searchHistogram{
			buckets: append([]uint64(nil), h.buckets...),
			count:   h.count,
			sum:     h.sum,
		}
		search[k] = copied
	}
	quotas := make(map[string]float64, len(s.metrics.quotas))
	for k, v := range s.metrics.quotas {
		quotas[k] = v
	}
	verification := make(map[string]float64, len(s.metrics.verification))
	for k, v := range s.metrics.verification {
		verification[k] = v
	}
	s.metrics.mu.Unlock()

	if len(search) > 0 {
		b.WriteString("# HELP registry_search_duration_seconds Search request duration.\n")
		b.WriteString("# TYPE registry_search_duration_seconds histogram\n")
		outcomes := sortedKeys(search)
		for _, outcome := range outcomes {
			h := search[outcome]
			for i, bound := range searchBuckets {
				fmt.Fprintf(&b, "registry_search_duration_seconds_bucket{outcome=\"%s\",le=\"%s\"} %d\n",
					promLabel(outcome), strconv.FormatFloat(bound, 'g', -1, 64), h.buckets[i])
			}
			fmt.Fprintf(&b, "registry_search_duration_seconds_bucket{outcome=\"%s\",le=\"+Inf\"} %d\n",
				promLabel(outcome), h.count)
			fmt.Fprintf(&b, "registry_search_duration_seconds_sum{outcome=\"%s\"} %s\n",
				promLabel(outcome), strconv.FormatFloat(h.sum, 'g', -1, 64))
			fmt.Fprintf(&b, "registry_search_duration_seconds_count{outcome=\"%s\"} %d\n",
				promLabel(outcome), h.count)
		}
	}

	b.WriteString("# HELP registry_publish_sessions Current publish sessions by state.\n")
	b.WriteString("# TYPE registry_publish_sessions gauge\n")
	counts := s.sessionStateCounts()
	states := make([]string, 0, len(counts))
	for st := range counts {
		states = append(states, st)
	}
	sort.Strings(states)
	for _, st := range states {
		fmt.Fprintf(&b, "registry_publish_sessions{state=\"%s\"} %d\n", promLabel(st), counts[st])
	}

	degraded := 0
	if s.Degraded() {
		degraded = 1
	}
	b.WriteString("# HELP registry_degraded Whether the OCI backend is unreachable (catalog-only mode).\n")
	b.WriteString("# TYPE registry_degraded gauge\n")
	fmt.Fprintf(&b, "registry_degraded %d\n", degraded)

	if len(quotas) > 0 {
		b.WriteString("# HELP registry_quota_rejections_total Quota rejections by quota key.\n")
		b.WriteString("# TYPE registry_quota_rejections_total counter\n")
		for _, q := range sortedKeys(quotas) {
			fmt.Fprintf(&b, "registry_quota_rejections_total{quota=\"%s\"} %s\n",
				promLabel(q), strconv.FormatFloat(quotas[q], 'g', -1, 64))
		}
	}

	if len(verification) > 0 {
		b.WriteString("# HELP registry_verification_results_total Verification hook results by cosign status.\n")
		b.WriteString("# TYPE registry_verification_results_total counter\n")
		for _, st := range sortedKeys(verification) {
			fmt.Fprintf(&b, "registry_verification_results_total{status=\"%s\"} %s\n",
				promLabel(st), strconv.FormatFloat(verification[st], 'g', -1, 64))
		}
	}
	return b.String()
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func promLabel(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return s
}

func (s *Server) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = w.Write([]byte(s.MetricsText()))
}
