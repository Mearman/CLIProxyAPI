package auth

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
)

// claimStore is one instance's store; instances share the journal, as they share the replicated store.
type claimStore struct {
	expectationStore
	codex.RefreshJournal
}

// rotatingExecutor hands out the next made-up token pair for the one it is given, as a provider with rotating refresh tokens does.
type rotatingExecutor struct {
	afterAuthTestExecutor
	provider string

	mu      sync.Mutex
	grants  []string
	fail    error
	arrived chan struct{}
	release chan struct{}
}

func (e *rotatingExecutor) Identifier() string { return e.provider }

func (e *rotatingExecutor) Refresh(_ context.Context, auth *Auth) (*Auth, error) {
	grant, _ := auth.Metadata["refresh_token"].(string)
	e.mu.Lock()
	e.grants = append(e.grants, grant)
	arrived, release, fail := e.arrived, e.release, e.fail
	e.arrived = nil
	e.mu.Unlock()
	if arrived != nil {
		close(arrived)
		<-release
	}
	if fail != nil {
		return nil, fail
	}
	updated := auth.Clone()
	updated.Metadata["access_token"] = "made-up-access-1"
	updated.Metadata["refresh_token"] = "made-up-refresh-1"
	return updated, nil
}

func claimInstance(t *testing.T, provider string, journal codex.RefreshJournal, executor *rotatingExecutor) (*Manager, string) {
	t.Helper()
	auth := expectationTestAuth(provider+"-claimed.json", provider, "made-up-refresh-0")
	store := &claimStore{expectationStore: expectationStore{list: []*Auth{auth}}, RefreshJournal: journal}
	manager := NewManager(store, nil, nil)
	manager.RegisterExecutor(executor)
	if err := manager.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	return manager, auth.ID
}

func TestEveryProviderSpendsARefreshGrantOnce(t *testing.T) {
	for _, provider := range []string{"xai", "kimi", "antigravity", "mcp", "devin"} {
		t.Run(provider, func(t *testing.T) {
			ctx := context.Background()
			journal := codex.NewMemoryRefreshJournal()
			arrived, release := make(chan struct{}), make(chan struct{})
			executor := &rotatingExecutor{provider: provider, arrived: arrived, release: release}
			first, id := claimInstance(t, provider, journal, executor)
			second, _ := claimInstance(t, provider, journal, executor)

			done := make(chan error, 1)
			go func() {
				_, err := first.ForceRefreshAuth(ctx, id)
				done <- err
			}()
			select {
			case <-arrived:
			case <-time.After(5 * time.Second):
				t.Fatal("the first instance never reached the provider")
			}
			_, errPending := second.ForceRefreshAuth(ctx, id)
			close(release)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if errPending == nil {
				t.Fatal("the second instance refreshed while the first held the grant")
			}

			adopted, err := second.ForceRefreshAuth(ctx, id)
			if err != nil {
				t.Fatalf("adopting the first instance's rotation: %v", err)
			}
			if got := adopted.Metadata["refresh_token"]; got != "made-up-refresh-1" {
				t.Fatalf("adopted refresh token = %v", got)
			}
			if len(executor.grants) != 1 {
				t.Fatalf("the provider saw grants %q, want the first one once", executor.grants)
			}
		})
	}
}

// A provider that could not be reached leaves the grant free to try again.
func TestAFailedRefreshReleasesItsClaim(t *testing.T) {
	ctx := context.Background()
	journal := codex.NewMemoryRefreshJournal()
	executor := &rotatingExecutor{provider: "xai", fail: errors.New("made-up outage")}
	first, id := claimInstance(t, "xai", journal, executor)
	second, _ := claimInstance(t, "xai", journal, executor)
	if _, err := first.ForceRefreshAuth(ctx, id); err == nil {
		t.Fatal("the failed refresh reported success")
	}
	executor.fail = nil
	if _, err := second.ForceRefreshAuth(ctx, id); err != nil {
		t.Fatalf("the grant was not released: %v", err)
	}
	if len(executor.grants) != 2 {
		t.Fatalf("the provider saw grants %q", executor.grants)
	}
}
