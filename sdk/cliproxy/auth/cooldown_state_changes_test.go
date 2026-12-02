package auth

import (
	"context"
	"sync"
	"testing"
	"time"
)

// changingCooldownStore is a cooldown store whose contents another party can replace, as a store shared with other instances can be.
type changingCooldownStore struct {
	mu      sync.Mutex
	records []CooldownStateRecord
	loads   int
}

func (s *changingCooldownStore) Load(context.Context) ([]CooldownStateRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loads++
	return append([]CooldownStateRecord(nil), s.records...), nil
}

func (s *changingCooldownStore) Save(context.Context, []CooldownStateRecord) error { return nil }

func (s *changingCooldownStore) replace(records ...CooldownStateRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records = records
}

func TestCooldownStateIsRestoredEachTimeTheStoreReportsAChange(t *testing.T) {
	store := &changingCooldownStore{}
	manager := NewManager(nil, nil, nil)
	if _, err := manager.Register(context.Background(), &Auth{ID: "shared-login", Provider: "claude"}); err != nil {
		t.Fatalf("register auth: %v", err)
	}
	manager.SetCooldownStateStore(store)

	changes := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		manager.RestoreCooldownStatesOnChange(context.Background(), changes)
	}()

	retryAt := time.Now().Add(time.Hour)
	store.replace(CooldownStateRecord{
		Provider:       "claude",
		AuthID:         "shared-login",
		NextRetryAfter: retryAt,
		Quota:          QuotaState{Exceeded: true, NextRecoverAt: retryAt},
		UpdatedAt:      time.Now(),
	})
	changes <- struct{}{}
	// A closed channel ends the loop only after the signal sent before it was handled.
	close(changes)
	<-done

	auth, ok := manager.GetByID("shared-login")
	if !ok || !auth.NextRetryAfter.Equal(retryAt) {
		t.Fatalf("auth NextRetryAfter = %v after the store reported a change, want the shared deadline %v", auth.NextRetryAfter, retryAt)
	}
	if store.loads != 1 {
		t.Fatalf("store loaded %d times for one change, want 1", store.loads)
	}
}

func TestRestoringOnChangeStopsWhenTheContextEnds(t *testing.T) {
	manager := NewManager(nil, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		manager.RestoreCooldownStatesOnChange(ctx, make(chan struct{}))
	}()
	cancel()
	<-done
}
