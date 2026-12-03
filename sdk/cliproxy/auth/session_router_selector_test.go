package auth

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

// routedManager registers the given logins for one provider and model behind a session-affinity selector with router attached.
func routedManager(t *testing.T, provider, model string, router *SessionRouter, auths ...*Auth) *Manager {
	t.Helper()
	ctx := context.Background()
	manager := NewManager(nil, nil, nil)
	affinity := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{Fallback: &RoundRobinSelector{}, TTL: time.Hour})
	t.Cleanup(affinity.Stop)
	manager.SetSelector(affinity)
	manager.SetSessionRouter(router)
	manager.RegisterExecutor(schedulerTestExecutor{provider: provider})
	for _, auth := range auths {
		auth.Provider = provider
		auth.Status = StatusActive
		if _, err := manager.Register(WithSkipPersist(ctx), auth); err != nil {
			t.Fatalf("Register(%s): %v", auth.ID, err)
		}
		registry.GetGlobalRegistry().RegisterClient(auth.ID, provider, []*registry.ModelInfo{{ID: model}})
		id := auth.ID
		t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(id) })
	}
	return manager
}

func claudeCodeOptions(sessionID string, body []byte) cliproxyexecutor.Options {
	headers := http.Header{}
	if sessionID != "" {
		headers.Set("X-Claude-Code-Session-Id", sessionID)
	}
	return cliproxyexecutor.Options{Headers: headers, OriginalRequest: body}
}

func pickID(t *testing.T, manager *Manager, provider, model string, opts cliproxyexecutor.Options) string {
	t.Helper()
	auth, _, err := manager.pickNext(context.Background(), provider, model, opts, nil)
	if err != nil {
		t.Fatalf("pickNext: %v", err)
	}
	return auth.ID
}

func TestSessionRoutingSendsEachSessionToItsRepositorysLogin(t *testing.T) {
	const provider, model = "route-sel", "route-sel-model"
	router, _ := newTestRouter(t, `{"version":1,"rules":[
		{"path_prefix":"/work/repo-a","auth_id":"login-1"},
		{"path_prefix":"/work/repo-b","auth_id":"login-2"}]}`)
	manager := routedManager(t, provider, model, router, &Auth{ID: "login-1"}, &Auth{ID: "login-2"}, &Auth{ID: "login-3"})

	for i := 0; i < 4; i++ {
		if got := pickID(t, manager, provider, model, claudeCodeOptions("session-b", claudeCodeBody(t, "", bashCall("cd /work/repo-b && make")))); got != "login-2" {
			t.Fatalf("session-b pick %d = %s, want login-2", i, got)
		}
		if got := pickID(t, manager, provider, model, claudeCodeOptions("session-a", claudeCodeBody(t, "", writeCall("/work/repo-a/f")))); got != "login-1" {
			t.Fatalf("session-a pick %d = %s, want login-1", i, got)
		}
	}
	if counts := router.Counts(); counts != (SessionRouteCounts{Routed: 2}) {
		t.Fatalf("Counts() = %+v, want two routed sessions", counts)
	}
}

func TestSessionRoutingLeavesUnmatchedSessionsToTheExistingSelectionAndCountsThem(t *testing.T) {
	const provider, model = "route-unmatched", "route-unmatched-model"
	router, _ := newTestRouter(t, `{"version":1,"rules":[{"path_prefix":"/work/repo-a","auth_id":"login-1"}]}`)
	manager := routedManager(t, provider, model, router, &Auth{ID: "login-1"}, &Auth{ID: "login-2"})

	first := pickID(t, manager, provider, model, claudeCodeOptions("elsewhere", claudeCodeBody(t, "", writeCall("/tmp/x"))))
	for i := 0; i < 3; i++ {
		if got := pickID(t, manager, provider, model, claudeCodeOptions("elsewhere", claudeCodeBody(t, "", writeCall("/tmp/x")))); got != first {
			t.Fatalf("unmatched session moved from %s to %s: the existing affinity should keep it", first, got)
		}
	}
	if counts := router.Counts(); counts != (SessionRouteCounts{Unrouted: 1}) {
		t.Fatalf("Counts() = %+v, want one unrouted session", counts)
	}
}

func TestSessionRoutingIgnoresRequestsWithoutAClaudeCodeSessionHeader(t *testing.T) {
	const provider, model = "route-noheader", "route-noheader-model"
	router, _ := newTestRouter(t, `{"version":1,"rules":[{"path_prefix":"/work/repo-a","auth_id":"login-2"}]}`)
	manager := routedManager(t, provider, model, router, &Auth{ID: "login-1"}, &Auth{ID: "login-2"})
	body := claudeCodeBody(t, "", writeCall("/work/repo-a/f"))
	seen := map[string]bool{}
	for i := 0; i < 4; i++ {
		seen[pickID(t, manager, provider, model, cliproxyexecutor.Options{OriginalRequest: body})] = true
	}
	if !seen["login-1"] {
		t.Fatalf("requests without the header were routed: picks %v never reached login-1", seen)
	}
	if counts := router.Counts(); counts != (SessionRouteCounts{}) {
		t.Fatalf("Counts() = %+v, want nothing counted", counts)
	}
}

func TestSessionRoutingOutranksAnEarlierBindingWhenTheRulesChange(t *testing.T) {
	const provider, model = "route-reload", "route-reload-model"
	router, _ := newTestRouter(t, `{"version":1,"rules":[{"path_prefix":"/work/repo-a","auth_id":"login-1"}]}`)
	manager := routedManager(t, provider, model, router, &Auth{ID: "login-1"}, &Auth{ID: "login-2"})
	opts := func() cliproxyexecutor.Options {
		return claudeCodeOptions("s", claudeCodeBody(t, "", writeCall("/work/repo-a/f")))
	}
	if got := pickID(t, manager, provider, model, opts()); got != "login-1" {
		t.Fatalf("before the change = %s, want login-1", got)
	}
	router.SetTable(mustRoutingTable(t, `{"version":1,"rules":[{"path_prefix":"/work/repo-a","auth_id":"login-2"}]}`))
	if got := pickID(t, manager, provider, model, opts()); got != "login-2" {
		t.Fatalf("after the change = %s, want login-2", got)
	}
}

func TestSessionRoutingPrefersTheFirstLoginOfAnAccount(t *testing.T) {
	const model = "route-account-model"
	router, _ := newTestRouter(t, `{"version":1,"rules":[{"path_prefix":"/work/repo-a","account_uuid":"ACCT-2"}]}`)
	manager := routedManager(t, "claude", model, router,
		&Auth{ID: "one", Metadata: map[string]any{"account_uuid": "acct-1", "organization_uuid": "org"}},
		&Auth{ID: "two-late", Metadata: map[string]any{"account_uuid": "acct-2", "organization_uuid": "org", MetadataKeyLoginAt: "2026-12-02T00:00:00Z"}},
		&Auth{ID: "two-early", Metadata: map[string]any{"account_uuid": "acct-2", "organization_uuid": "org", MetadataKeyLoginAt: "2026-12-01T00:00:00Z"}},
	)
	if got := pickID(t, manager, "claude", model, claudeCodeOptions("s", claudeCodeBody(t, "", writeCall("/work/repo-a/f")))); got != "two-early" {
		t.Fatalf("pick = %s, want two-early (the first login of acct-2)", got)
	}
}

func TestSessionRoutingFallsBackToAnAccountSiblingOfAnUnavailableLogin(t *testing.T) {
	const model = "route-sibling-model"
	router, _ := newTestRouter(t, `{"version":1,"rules":[{"path_prefix":"/work/repo-a","auth_id":"two-early"}]}`)
	manager := routedManager(t, "claude", model, router,
		&Auth{ID: "one", Metadata: map[string]any{"account_uuid": "acct-1", "organization_uuid": "org"}},
		&Auth{ID: "two-late", Metadata: map[string]any{"account_uuid": "acct-2", "organization_uuid": "org", MetadataKeyLoginAt: "2026-12-02T00:00:00Z"}},
		&Auth{ID: "two-early", Metadata: map[string]any{"account_uuid": "acct-2", "organization_uuid": "org", MetadataKeyLoginAt: "2026-12-01T00:00:00Z"}},
	)
	auth, _, err := manager.pickNext(context.Background(), "claude", model, claudeCodeOptions("s", claudeCodeBody(t, "", writeCall("/work/repo-a/f"))), map[string]struct{}{"two-early": {}})
	if err != nil {
		t.Fatalf("pickNext: %v", err)
	}
	if auth.ID != "two-late" {
		t.Fatalf("pick with two-early tried = %s, want its sibling two-late", auth.ID)
	}
}

func TestSessionRoutingCountsAPreferredLoginThatCannotServe(t *testing.T) {
	const provider, model = "route-unserved", "route-unserved-model"
	router, _ := newTestRouter(t, `{"version":1,"rules":[{"path_prefix":"/work/repo-a","auth_id":"absent"}]}`)
	manager := routedManager(t, provider, model, router, &Auth{ID: "login-1"})
	if got := pickID(t, manager, provider, model, claudeCodeOptions("s", claudeCodeBody(t, "", writeCall("/work/repo-a/f")))); got != "login-1" {
		t.Fatalf("pick = %s, want the existing selection's login-1", got)
	}
	if counts := router.Counts(); counts != (SessionRouteCounts{Unserved: 1}) {
		t.Fatalf("Counts() = %+v, want one unserved session", counts)
	}
}

func TestSessionRoutingAModelOnlyRuleLeavesTheLoginToTheExistingSelection(t *testing.T) {
	const provider, model = "route-modelonly", "route-modelonly-model"
	router, _ := newTestRouter(t, `{"version":1,"rules":[{"path_prefix":"/work/repo-a","model":"other-model"}]}`)
	manager := routedManager(t, provider, model, router, &Auth{ID: "login-1"})
	if got := pickID(t, manager, provider, model, claudeCodeOptions("s", claudeCodeBody(t, "", writeCall("/work/repo-a/f")))); got != "login-1" {
		t.Fatalf("pick = %s, want login-1", got)
	}
	if counts := router.Counts(); counts != (SessionRouteCounts{Routed: 1}) {
		t.Fatalf("Counts() = %+v, want one routed session", counts)
	}
}

func TestSessionRoutingWorksOnTheMixedProviderPath(t *testing.T) {
	const provider, model = "route-mixed", "route-mixed-model"
	router, _ := newTestRouter(t, `{"version":1,"rules":[{"path_prefix":"/work/repo-a","auth_id":"login-2"}]}`)
	manager := routedManager(t, provider, model, router, &Auth{ID: "login-1"}, &Auth{ID: "login-2"})
	for i := 0; i < 3; i++ {
		auth, _, _, err := manager.pickNextMixed(context.Background(), []string{provider}, model, claudeCodeOptions("s", claudeCodeBody(t, "", writeCall("/work/repo-a/f"))), nil)
		if err != nil {
			t.Fatalf("pickNextMixed: %v", err)
		}
		if auth.ID != "login-2" {
			t.Fatalf("mixed pick %d = %s, want login-2", i, auth.ID)
		}
	}
}
