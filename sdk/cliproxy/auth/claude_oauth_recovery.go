package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/MoeForge/moego/ojson"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

const claudeOrganisationOAuthRefusal = "oauth authentication is currently not allowed for this organization"

func claudeOrganisationRecoveryModels(a *Auth, now time.Time) []string {
	if a == nil || a.Provider != "claude" || a.AuthKind() != AuthKindOAuth || a.Disabled || a.Status == StatusDisabled || a.ClaudeNoSeat() || signInEnded(a, now) || effectiveAuthForceUntil(a).After(now) || effectiveCredQuotaForceUntil(a).After(now) {
		return nil
	}
	var models []string
	for model, state := range a.ModelStates {
		if claudeOrganisationCooldownRecoverable(state, now) {
			models = append(models, model)
		}
	}
	return models
}

func claudeOrganisationCooldownRecoverable(state *ModelState, now time.Time) bool {
	if state == nil || state.Status == StatusDisabled || !state.NextRetryAfter.After(now) || state.forceCooldownUntil.After(now) ||
		state.quotaForceCooldownUntil.After(now) || state.Quota.Exceeded && state.Quota.NextRecoverAt.After(now) {
		return false
	}
	return isClaudeOrganisationOAuthRefusal(state.LastError)
}

func isClaudeOrganisationOAuthRefusal(err *Error) bool {
	return err != nil && err.StatusCode() == http.StatusForbidden && strings.Contains(strings.ToLower(err.Message), claudeOrganisationOAuthRefusal)
}

func (m *Manager) reconcileClaudeOrganisationOAuth(ctx context.Context, snapshot *Auth) (bool, error) {
	models := claudeOrganisationRecoveryModels(snapshot, time.Now())
	if len(models) == 0 {
		return false, nil
	}
	executor := m.executorFor(snapshot.Provider)
	if executor == nil {
		return false, errors.New("Claude token count executor unavailable")
	}
	var cleared bool
	var failures []error
	for _, model := range models {
		startedAt := time.Now()
		sequence := m.nextExecutionSeq()
		// Account usage can still work during an organisation policy denial. Token
		// counting checks this model against Anthropic without requesting inference.
		probeCtx, cancel := context.WithTimeout(m.WithAuthTransport(ctx, snapshot), 15*time.Second)
		response, err := executor.CountTokens(probeCtx, snapshot, cliproxyexecutor.Request{
			Model: model, Payload: []byte(`{"messages":[{"role":"user","content":"Hello"}]}`),
		}, cliproxyexecutor.Options{SourceFormat: sdktranslator.FormatClaude})
		cancel()
		if err != nil {
			failures = append(failures, fmt.Errorf("Claude organisation OAuth probe failed (HTTP %d)", statusCodeFromError(err)))
			continue
		}
		// Local token estimation does not return upstream headers.
		if len(response.Headers) == 0 || ojson.GetBytesNoCopy(response.Payload, "input_tokens").Int() <= 0 {
			continue
		}
		m.MarkResult(ctx, Result{
			AuthID: snapshot.ID, Provider: snapshot.Provider, Model: model, Success: true,
			SkipQuotaObservation: true, stateOnly: true, StartedAt: startedAt, ExecutionSeq: sequence,
			claudeOrganisationOAuthProbe: true,
			CredentialVersion:            snapshot.CredentialVersion, RegistrationEpoch: snapshot.RegistrationEpoch,
		})
		if current, ok := m.GetByID(snapshot.ID); ok && current.CredentialVersion == snapshot.CredentialVersion {
			state := current.ModelStates[model]
			cleared = cleared || state == nil || !state.NextRetryAfter.After(time.Now())
		}
	}
	return cleared, errors.Join(failures...)
}
