package store

import (
	"context"
	"testing"
)

// TestIdempotencyFirstWriterWins pins the conditional-insert discipline
// in both backends: a concurrent duplicate can never clobber a stored
// replay, and the stored response replays byte-identically.
func TestIdempotencyFirstWriterWins(t *testing.T) {
	t.Run("memory", func(t *testing.T) {
		s := NewMemoryStore()
		checkIdem(t, s)
	})
	t.Run("pg", func(t *testing.T) {
		checkIdem(t, newPG(t))
	})
}

func checkIdem(t *testing.T, s Store) {
	t.Helper()
	ctx := context.Background()
	if _, _, ok, err := s.LoadIdempotency(ctx, "k1"); ok || err != nil {
		t.Fatalf("pre-save load: ok=%v err=%v", ok, err)
	}
	if err := s.SaveIdempotency(ctx, "k1", 201, []byte(`{"version":1}`)); err != nil {
		t.Fatal(err)
	}
	// A second writer for the same key must be a no-op.
	if err := s.SaveIdempotency(ctx, "k1", 500, []byte(`{"clobbered":true}`)); err != nil {
		t.Fatal(err)
	}
	status, body, ok, err := s.LoadIdempotency(ctx, "k1")
	if !ok || err != nil {
		t.Fatalf("load after save: ok=%v err=%v", ok, err)
	}
	if status != 201 || string(body) != `{"version":1}` {
		t.Fatalf("replay clobbered: status=%d body=%s", status, body)
	}
	// Distinct keys stay independent.
	if err := s.SaveIdempotency(ctx, "k2", 200, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if status, _, ok, _ := s.LoadIdempotency(ctx, "k2"); !ok || status != 200 {
		t.Fatalf("independent key lost: status=%d ok=%v", status, ok)
	}
}
