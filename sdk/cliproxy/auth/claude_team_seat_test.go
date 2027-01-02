package auth

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	baseauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth"
)

type teamSeatProfileExecutor struct {
	stub429CooldownExecutor
	tier string
}

func (e *teamSeatProfileExecutor) HttpRequest(_ context.Context, _ *Auth, req *http.Request) (*http.Response, error) {
	if req.URL.String() != baseauth.ClaudeOAuthProfileURL {
		panic("unexpected request: " + req.URL.String())
	}
	body := `{"organization":{"organization_type":"claude_team","seat_tier":"` + e.tier + `"}}`
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
}

func TestClaudeTeamSeatControlsRoutingInBothDirections(t *testing.T) {
	m := NewManager(nil, nil, nil)
	e := &teamSeatProfileExecutor{stub429CooldownExecutor: stub429CooldownExecutor{id: "claude"}, tier: "unassigned"}
	m.RegisterExecutor(e)
	ctx := t.Context()
	const id = "team.json"
	_, err := m.Register(ctx, &Auth{
		ID: id, Provider: "claude",
		Attributes: map[string]string{AttributeAuthKind: AuthKindOAuth},
		Metadata:   map[string]any{"organization_type": "claude_team"},
	})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	check := func(offset time.Duration, wantBlocked bool) {
		t.Helper()
		if err := m.refreshClaudeTeamSeat(ctx, id, now.Add(offset)); err != nil {
			t.Fatal(err)
		}
		a, ok := m.GetByID(id)
		if !ok || a.ClaudeNoSeat() != wantBlocked {
			t.Fatalf("profile seat block = %v, want %v", ok && a.ClaudeNoSeat(), wantBlocked)
		}
		blocked, reason, _ := isAuthBlockedForModel(a, "claude-sonnet-5-6", now.Add(offset))
		if blocked != wantBlocked || (blocked && reason == blockReasonCooldown) {
			t.Fatalf("route blocked = %v, reason = %v", blocked, reason)
		}
		if got := CooldownSnapshotForAuth(a, now.Add(offset)); len(got) != 0 {
			t.Fatalf("seat state created a cooldown: %v", got)
		}
	}
	check(0, true)
	m.MarkResult(ctx, Result{AuthID: id, Provider: "claude", Model: "claude-sonnet-5-6", Error: &Error{
		HTTPStatus: http.StatusForbidden, Message: claudeOrganisationOAuthRefusal,
	}})
	a, _ := m.GetByID(id)
	if a.Failed != 0 || len(a.ModelStates) != 0 {
		t.Fatal("a late OAuth refusal for an unseated login created a failed request or a model cooldown")
	}
	e.tier = "team_tier_1"
	check(time.Hour, false)
	e.tier = "unassigned"
	check(2*time.Hour, true)
}

func TestClaudeOrganisationRecoveryScheduleRetainsDueProbe(t *testing.T) {
	ctx := t.Context()
	m := NewManager(nil, nil, nil)
	now := time.Now()
	const id = "oauth-team.json"
	_, err := m.Register(ctx, &Auth{
		ID: id, Provider: "claude",
		Attributes: map[string]string{AttributeAuthKind: AuthKindOAuth},
	})
	if err != nil {
		t.Fatal(err)
	}
	m.MarkResult(ctx, Result{AuthID: id, Provider: "claude", Model: "claude-sonnet-5-6", Error: &Error{
		HTTPStatus: http.StatusForbidden, Message: claudeOrganisationOAuthRefusal,
	}})
	m.quotaProbes = map[string]*quotaProbeSchedule{id: {next: now}}
	probes := m.dueQuotaProbes(now)
	if len(probes) != 1 || probes[0] != id {
		t.Fatalf("due organisation OAuth probes = %v, want [%s]", probes, id)
	}
}
