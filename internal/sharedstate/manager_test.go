package sharedstate

import (
	"context"
	"net/http"
	"testing"
	"time"

	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

const testModel = "claude-sonnet-4-5"

func newManager(t *testing.T, store *CooldownStore, authID string) *cliproxyauth.Manager {
	t.Helper()
	manager := cliproxyauth.NewManager(nil, nil, nil)
	if _, err := manager.Register(context.Background(), &cliproxyauth.Auth{ID: authID, Provider: "claude"}); err != nil {
		t.Fatalf("register auth: %v", err)
	}
	manager.SetCooldownStateStore(store)
	return manager
}

func rateLimit(manager *cliproxyauth.Manager, authID string, retryAfter time.Duration) {
	manager.MarkResult(context.Background(), cliproxyauth.Result{
		AuthID:          authID,
		Provider:        "claude",
		Model:           testModel,
		Success:         false,
		RetryAfter:      &retryAfter,
		CredentialScope: true,
		Error:           &cliproxyauth.Error{HTTPStatus: http.StatusTooManyRequests, Message: "rate limited"},
	})
}

func TestARateLimitIsRecordedWithoutTheStoreBeingReachable(t *testing.T) {
	remote := newFakeRemote()
	remote.setDown(true)
	store := newHost(t, t.TempDir(), "host-a", remote)
	manager := newManager(t, store, "login-1")

	rateLimit(manager, "login-1", time.Hour)

	if remote.callCount() != 0 {
		t.Fatalf("recording a rate limit made %d store calls, want none on the request path", remote.callCount())
	}
	if got := loaded(t, store)["login-1|"]; got.IsZero() {
		t.Fatalf("the rate limit was not kept locally while the store was down: %v", loaded(t, store))
	}
}

func TestAnotherHostAvoidsALoginTheFirstHostFoundRateLimited(t *testing.T) {
	remote := newFakeRemote()
	storeA := newHost(t, t.TempDir(), "host-a", remote)
	storeB := newHost(t, t.TempDir(), "host-b", remote)
	managerA := newManager(t, storeA, "login-1")
	managerB := newManager(t, storeB, "login-1")

	rateLimit(managerA, "login-1", time.Hour)
	mustSync(t, storeA)
	mustSync(t, storeB)
	if err := managerB.RestoreCooldownStates(context.Background()); err != nil {
		t.Fatalf("RestoreCooldownStates() error = %v", err)
	}

	auth, ok := managerB.GetByID("login-1")
	if !ok || !auth.NextRetryAfter.After(time.Now().Add(50*time.Minute)) {
		t.Fatalf("host b still treats login-1 as available: NextRetryAfter = %v", auth.NextRetryAfter)
	}
}

func TestARestartKeepsOneSnapshotPerHost(t *testing.T) {
	remote := newFakeRemote()
	dir := t.TempDir()
	first := newHost(t, dir, "host-a", remote)
	mustSave(t, first, record("login-1", "", time.Hour))
	mustSync(t, first)
	before := string(remote.objects["cooldown/host-a.json"])

	restarted := newHost(t, dir, "host-a", remote)
	mustSync(t, restarted)

	if len(remote.objects) != 1 {
		t.Fatalf("store holds %d objects after a restart, want one snapshot per host", len(remote.objects))
	}
	if after := string(remote.objects["cooldown/host-a.json"]); after != before {
		t.Fatalf("snapshot changed across a restart with no new state:\nbefore %s\nafter  %s", before, after)
	}
}
