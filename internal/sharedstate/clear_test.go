package sharedstate

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

const (
	clearTestAuth  = "claude-shared.json"
	clearTestModel = "claude-shared-model"
)

type instance struct {
	store   *CooldownStore
	manager *cliproxyauth.Manager
}

func newInstance(t *testing.T, dir, host string, remote Remote) instance {
	t.Helper()
	store := newHost(t, dir, host, remote)
	manager := cliproxyauth.NewManager(nil, nil, nil)
	manager.SetCooldownStateStore(store)
	if _, err := manager.Register(context.Background(), &cliproxyauth.Auth{ID: clearTestAuth, Provider: "claude"}); err != nil {
		t.Fatalf("Register() error = %v", err)
	}
	return instance{store: store, manager: manager}
}

func (i instance) exhaust() {
	retryAfter := 5 * 24 * time.Hour
	i.manager.MarkResult(context.Background(), cliproxyauth.Result{
		AuthID: clearTestAuth, Provider: "claude", Model: clearTestModel, CredentialScope: true, RetryAfter: &retryAfter,
		Error: &cliproxyauth.Error{HTTPStatus: http.StatusTooManyRequests, Message: "usage limit reached"},
	})
}

func (i instance) cooled(t *testing.T) bool {
	t.Helper()
	auth, ok := i.manager.GetByID(clearTestAuth)
	if !ok {
		t.Fatal("auth missing")
	}
	now := time.Now()
	if auth.Unavailable && auth.NextRetryAfter.After(now) || auth.Quota.Exceeded && auth.Quota.NextRecoverAt.After(now) {
		return true
	}
	for _, state := range auth.ModelStates {
		if state != nil && state.Unavailable && state.NextRetryAfter.After(now) {
			return true
		}
	}
	return false
}

// settle runs enough sync rounds for every snapshot to reach every instance and be republished.
func settle(t *testing.T, instances ...instance) {
	t.Helper()
	for range 3 {
		for _, i := range instances {
			mustSync(t, i.store)
			if err := i.manager.RestoreCooldownStates(context.Background()); err != nil {
				t.Fatalf("RestoreCooldownStates() error = %v", err)
			}
		}
	}
}

func fleet(t *testing.T, remote Remote) []instance {
	t.Helper()
	return []instance{newInstance(t, t.TempDir(), "host-a", remote), newInstance(t, t.TempDir(), "host-b", remote), newInstance(t, t.TempDir(), "host-c", remote)}
}

func wantCooled(t *testing.T, want bool, instances ...instance) {
	t.Helper()
	for n, i := range instances {
		if got := i.cooled(t); got != want {
			t.Errorf("instance %d cooled = %v, want %v", n, got, want)
		}
	}
}

func reset(t *testing.T, i instance) {
	t.Helper()
	if _, _, err := i.manager.ResetQuota(context.Background(), clearTestAuth); err != nil {
		t.Fatalf("ResetQuota() error = %v", err)
	}
}

func TestAResetOnOneInstanceClearsEveryInstanceForGood(t *testing.T) {
	hosts := fleet(t, newFakeRemote())
	hosts[0].exhaust()
	settle(t, hosts...)
	wantCooled(t, true, hosts...)

	reset(t, hosts[0])
	settle(t, hosts...)
	wantCooled(t, false, hosts...)
}

func TestAResetOnAnInstanceThatIsNotCooledClearsItsPeers(t *testing.T) {
	remote := newFakeRemote()
	hosts := fleet(t, remote)
	hosts[0].exhaust()
	mustSync(t, hosts[0].store)

	// The third instance has not synced yet, so it has nothing cooled to reset.
	reset(t, hosts[2])
	settle(t, hosts...)
	wantCooled(t, false, hosts...)
}

func TestAQuotaReportedAfterAResetStillSpreads(t *testing.T) {
	hosts := fleet(t, newFakeRemote())
	hosts[0].exhaust()
	settle(t, hosts...)
	reset(t, hosts[0])
	settle(t, hosts...)

	hosts[1].exhaust()
	settle(t, hosts...)
	wantCooled(t, true, hosts...)
}

func TestAResetSurvivesARestart(t *testing.T) {
	remote := newFakeRemote()
	dir := t.TempDir()
	first := newInstance(t, dir, "host-a", remote)
	stale := newInstance(t, t.TempDir(), "host-b", remote)
	first.exhaust()
	settle(t, first, stale)
	reset(t, first)
	mustSync(t, first.store)

	restarted := newInstance(t, dir, "host-a", remote)
	settle(t, restarted, stale)
	wantCooled(t, false, restarted, stale)
}

func TestASuccessIsNotOverwrittenByAnOlderPeerCooldown(t *testing.T) {
	remote := newFakeRemote()
	limited := newInstance(t, t.TempDir(), "host-a", remote)
	healthy := newInstance(t, t.TempDir(), "host-b", remote)
	limited.exhaust()
	mustSync(t, limited.store)

	// The healthy instance gets a 200 before it has seen its peer's cooldown.
	healthy.manager.MarkResult(context.Background(), cliproxyauth.Result{
		AuthID: clearTestAuth, Provider: "claude", Model: clearTestModel, Success: true, StartedAt: time.Now(),
	})
	settle(t, limited, healthy)
	wantCooled(t, false, limited, healthy)
}

func (i instance) fail(model string, status int, retryAfter time.Duration, message string) {
	i.manager.MarkResult(context.Background(), cliproxyauth.Result{
		AuthID: clearTestAuth, Provider: "claude", Model: model, RetryAfter: &retryAfter,
		Error: &cliproxyauth.Error{HTTPStatus: status, Message: message},
	})
}

func TestASuccessOnOneModelKeepsAnotherModelsCooldown(t *testing.T) {
	remote := newFakeRemote()
	limited := newInstance(t, t.TempDir(), "host-a", remote)
	healthy := newInstance(t, t.TempDir(), "host-b", remote)
	limited.fail(clearTestModel, http.StatusTooManyRequests, time.Hour, "rate limit")
	healthy.manager.MarkResult(context.Background(), cliproxyauth.Result{
		AuthID: clearTestAuth, Provider: "claude", Model: "claude-other-model", Success: true, StartedAt: time.Now(),
	})
	settle(t, limited, healthy)
	wantCooled(t, true, limited, healthy)
}

func TestAShorterQuotaAfterAResetReplacesTheVoidedDeadline(t *testing.T) {
	remote := newFakeRemote()
	first := newInstance(t, t.TempDir(), "host-a", remote)
	stale := newInstance(t, t.TempDir(), "host-b", remote)
	first.exhaust()
	settle(t, first, stale)
	reset(t, first)
	first.fail(clearTestModel, http.StatusTooManyRequests, time.Hour, "rate limit")
	settle(t, first, stale)

	for n, i := range []instance{first, stale} {
		auth, _ := i.manager.GetByID(clearTestAuth)
		latest := auth.NextRetryAfter
		for _, state := range auth.ModelStates {
			if state.NextRetryAfter.After(latest) {
				latest = state.NextRetryAfter
			}
		}
		if wait := time.Until(latest); wait <= 0 || wait > 2*time.Hour {
			t.Errorf("instance %d cooled for %v, want about an hour", n, wait)
		}
	}
}

func TestAClearedModelLeavesNoSummaryCoolingTheCredential(t *testing.T) {
	remote := newFakeRemote()
	limited := newInstance(t, t.TempDir(), "host-a", remote)
	healthy := newInstance(t, t.TempDir(), "host-b", remote)
	idle := newInstance(t, t.TempDir(), "host-c", remote)
	limited.fail(clearTestModel, http.StatusTooManyRequests, time.Hour, "rate limit")
	mustSync(t, limited.store)
	healthy.manager.MarkResult(context.Background(), cliproxyauth.Result{
		AuthID: clearTestAuth, Provider: "claude", Model: clearTestModel, Success: true, StartedAt: time.Now(),
	})
	settle(t, limited, healthy, idle)
	wantCooled(t, false, limited, healthy, idle)
}

func TestAShorterQuotaReplacesAVoidedWrapOverAModelsOwnCooldown(t *testing.T) {
	remote := newFakeRemote()
	first := newInstance(t, t.TempDir(), "host-a", remote)
	stale := newInstance(t, t.TempDir(), "host-b", remote)
	first.fail("claude-own-model", http.StatusNotFound, time.Minute, "model not found")
	first.fail(clearTestModel, http.StatusInternalServerError, time.Minute, "upstream error")
	first.exhaust()
	settle(t, first, stale)
	reset(t, first)
	first.fail(clearTestModel, http.StatusTooManyRequests, time.Hour, "rate limit")
	settle(t, first, stale)
	for n, i := range []instance{first, stale} {
		auth, _ := i.manager.GetByID(clearTestAuth)
		if state := auth.ModelStates[clearTestModel]; state != nil && time.Until(state.NextRetryAfter) > 24*time.Hour {
			t.Errorf("instance %d still holds the voided deadline on the model", n)
		}
	}
}

func (i instance) forbid(token string) {
	i.manager.MarkResult(context.Background(), cliproxyauth.Result{
		AuthID: clearTestAuth, Provider: "claude", Model: clearTestModel,
		Error: &cliproxyauth.Error{HTTPStatus: http.StatusForbidden, Message: "payment required"},
	})
}

func (i instance) reauth(t *testing.T, token string) {
	t.Helper()
	auth := &cliproxyauth.Auth{ID: clearTestAuth, Provider: "claude", Status: cliproxyauth.StatusActive, Metadata: map[string]any{"access_token": token, cliproxyauth.MetadataSignedInAt: token}}
	path := filepath.Join(t.TempDir(), "auth.json")
	if err := os.WriteFile(path, []byte(token), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	auth.BindFileSnapshot(path, []byte(token))
	if _, err := i.manager.Update(context.Background(), auth); err != nil {
		t.Fatalf("Update() error = %v", err)
	}
}

func TestAReauthOnOneInstanceStopsPeersHandingBackPaymentRequired(t *testing.T) {
	hosts := fleet(t, newFakeRemote())
	hosts[0].forbid("old")
	settle(t, hosts...)
	wantCooled(t, true, hosts...)

	// Only the first host has the new credential file so far.
	hosts[0].reauth(t, "new")
	settle(t, hosts...)
	wantCooled(t, false, hosts...)

	// A failure observed with the new credential still spreads.
	hosts[1].forbid("new")
	settle(t, hosts...)
	wantCooled(t, true, hosts...)
}

func TestACredentialWideFailureAfterAReauthSurvivesTheReplayedClear(t *testing.T) {
	hosts := fleet(t, newFakeRemote())
	hosts[0].reauth(t, "new")
	settle(t, hosts...)

	hosts[1].manager.MarkResult(context.Background(), cliproxyauth.Result{
		AuthID: clearTestAuth, Provider: "claude", CredentialScope: true,
		Error: &cliproxyauth.Error{HTTPStatus: http.StatusForbidden, Message: "payment required"},
	})
	settle(t, hosts...)
	wantCooled(t, true, hosts...)
}
