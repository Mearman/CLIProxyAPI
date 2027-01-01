package auth

import (
	"context"
	"net/http"
	"testing"
	"time"

	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

type seatRecoveryExecutor struct {
	recoveryUsageExecutor
	refused    bool
	usageReads int
}

func (e *seatRecoveryExecutor) HttpRequest(context.Context, *Auth, *http.Request) (*http.Response, error) {
	e.usageReads++
	return &http.Response{StatusCode: http.StatusTooManyRequests, Body: http.NoBody}, nil
}

func (e *seatRecoveryExecutor) CountTokens(context.Context, *Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	if e.refused {
		return cliproxyexecutor.Response{}, &Error{HTTPStatus: http.StatusForbidden, Message: "OAuth authentication is currently not allowed for this organization"}
	}
	return cliproxyexecutor.Response{Headers: http.Header{"Request-Id": {"upstream-probe"}}, Payload: []byte(`{"input_tokens":1}`)}, nil
}

func TestReconcileClaudeOrganisationOAuthAfterSeatChange(t *testing.T) {
	ctx := context.Background()
	m := NewManager(nil, nil, nil)
	e := &seatRecoveryExecutor{
		recoveryUsageExecutor: recoveryUsageExecutor{
			stub429CooldownExecutor: stub429CooldownExecutor{id: "claude"},
			usageURL:                ClaudeUsageURL,
			headroom:                true,
		},
		refused: true,
	}
	m.RegisterExecutor(e)
	const id = "team-login.json"
	const model = "claude-opus-5-6"
	const otherModel = "claude-sonnet-5-6"
	if _, err := m.Register(ctx, &Auth{ID: id, Provider: "claude", Attributes: map[string]string{"auth_kind": "oauth"}}); err != nil {
		t.Fatal(err)
	}
	m.MarkResult(ctx, Result{AuthID: id, Provider: "claude", Model: model, Error: &Error{
		HTTPStatus: http.StatusForbidden, Message: "OAuth authentication is currently not allowed for this organization",
	}})
	m.MarkResult(ctx, Result{AuthID: id, Provider: "claude", Model: otherModel, Error: &Error{
		HTTPStatus: http.StatusPaymentRequired, Message: "Payment required",
	}})
	before, _ := m.GetByID(id)
	if state := before.ModelStates[model]; state == nil || !state.NextRetryAfter.After(time.Now()) {
		t.Fatal("expected an organisation OAuth cooldown before recovery")
	}

	if cleared, _ := m.ReconcileQuota(ctx, id); cleared {
		t.Fatal("usage headroom cleared an organisation refusal before Anthropic accepted the model probe")
	}
	e.refused = false
	if cleared, err := m.ReconcileQuota(ctx, id); err != nil || !cleared {
		t.Fatalf("ReconcileQuota after the seat change = %v, %v", cleared, err)
	}
	if e.usageReads != 0 {
		t.Fatalf("organisation OAuth recovery made %d usage requests", e.usageReads)
	}
	after, _ := m.GetByID(id)
	if state := after.ModelStates[model]; state != nil && state.NextRetryAfter.After(time.Now()) {
		t.Fatal("the authorised model still has a cooldown after reconciliation")
	}
	if state := after.ModelStates[otherModel]; state == nil || !state.NextRetryAfter.After(time.Now()) {
		t.Fatal("the unrelated payment cooldown was cleared")
	}
}
