package auth

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const (
	reauthModel = "claude-reauth-model"
	otherModel  = "claude-reauth-other"
)

func reauthSnapshot(t *testing.T, id, token, signedInAt string) *Auth {
	t.Helper()
	path := filepath.Join(t.TempDir(), "auth.json")
	data := []byte(token + signedInAt)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	auth := &Auth{ID: id, Provider: "claude", Status: StatusActive, Metadata: map[string]any{"access_token": token, "refresh_token": "refresh-" + token, MetadataSignedInAt: signedInAt}}
	auth.BindFileSnapshot(path, data)
	return auth
}

func reauthFailure(m *Manager, id, model string, status int) {
	m.MarkResult(context.Background(), Result{AuthID: id, Provider: "claude", Model: model, Error: &Error{HTTPStatus: status, Message: http.StatusText(status)}})
}

func reauthBlocked(t *testing.T, m *Manager, id, model string) bool {
	t.Helper()
	auth, ok := m.GetByID(id)
	if !ok {
		t.Fatal("auth missing")
	}
	blocked, _, _ := isAuthBlockedForModel(auth, model, time.Now())
	return blocked
}

func reauthManager(t *testing.T, id string) *Manager {
	t.Helper()
	m := NewManager(nil, nil, nil)
	if _, err := m.Register(context.Background(), &Auth{ID: id, Provider: "claude", Status: StatusActive, Metadata: map[string]any{"access_token": "old", "refresh_token": "refresh-old", MetadataSignedInAt: "first"}}); err != nil {
		t.Fatalf("Register() error = %v", err)
	}
	return m
}

func reauthUpdate(t *testing.T, m *Manager, id, token, signedInAt string) {
	t.Helper()
	if _, err := m.Update(context.Background(), reauthSnapshot(t, id, token, signedInAt)); err != nil {
		t.Fatalf("Update() error = %v", err)
	}
}

func TestReauthClearsPaymentRequiredModelState(t *testing.T) {
	for _, status := range []int{http.StatusPaymentRequired, http.StatusForbidden} {
		id := "reauth-" + http.StatusText(status)
		m := reauthManager(t, id)
		reauthFailure(m, id, reauthModel, status)
		if !reauthBlocked(t, m, id, reauthModel) {
			t.Fatalf("status %d: model not blocked before re-auth", status)
		}
		reauthUpdate(t, m, id, "new", "second")
		if reauthBlocked(t, m, id, reauthModel) {
			t.Errorf("status %d: model still blocked after re-auth", status)
		}
	}
}

func TestReauthClearsPaymentRequiredCredential(t *testing.T) {
	const id = "reauth-credential"
	m := reauthManager(t, id)
	reauthFailure(m, id, "", http.StatusForbidden)
	if !reauthBlocked(t, m, id, reauthModel) {
		t.Fatal("credential not blocked before re-auth")
	}
	reauthUpdate(t, m, id, "new", "second")
	if reauthBlocked(t, m, id, reauthModel) {
		auth, _ := m.GetByID(id)
		t.Errorf("credential still blocked after re-auth: %q until %v", auth.StatusMessage, auth.NextRetryAfter)
	}
}

func TestReauthKeepsOtherCooldowns(t *testing.T) {
	const id = "reauth-controls"
	m := reauthManager(t, id)
	reauthFailure(m, id, reauthModel, http.StatusTooManyRequests)
	reauthFailure(m, id, otherModel, http.StatusNotFound)
	reauthUpdate(t, m, id, "new", "second")
	for _, model := range []string{reauthModel, otherModel} {
		if !reauthBlocked(t, m, id, model) {
			t.Errorf("%s no longer blocked after re-auth", model)
		}
	}
}

func TestUnchangedCredentialRewriteKeepsPaymentRequired(t *testing.T) {
	const id = "reauth-unchanged"
	m := reauthManager(t, id)
	reauthFailure(m, id, reauthModel, http.StatusForbidden)
	reauthUpdate(t, m, id, "old", "first")
	if !reauthBlocked(t, m, id, reauthModel) {
		t.Error("model unblocked by a rewrite with the same credential")
	}
}

func TestTokenRefreshFromAPeerKeepsCooldowns(t *testing.T) {
	const id = "reauth-refresh"
	m := reauthManager(t, id)
	reauthFailure(m, id, reauthModel, http.StatusForbidden)
	reauthFailure(m, id, otherModel, http.StatusTooManyRequests)
	// Both tokens rotate on a refresh; the sign-in does not.
	reauthUpdate(t, m, id, "new", "first")
	for _, model := range []string{reauthModel, otherModel} {
		if !reauthBlocked(t, m, id, model) {
			t.Errorf("%s unblocked by a token refresh", model)
		}
	}
}

func TestReauthKeepsTheQuotaDeadlineUnderAPaymentFailure(t *testing.T) {
	const id = "reauth-mixed"
	m := reauthManager(t, id)
	retryAfter := 5 * time.Hour
	m.MarkResult(context.Background(), Result{AuthID: id, Provider: "claude", Model: reauthModel, RetryAfter: &retryAfter, Error: &Error{HTTPStatus: http.StatusTooManyRequests, Message: "usage limit reached"}})
	reauthFailure(m, id, reauthModel, http.StatusForbidden)
	reauthUpdate(t, m, id, "new", "second")
	auth, _ := m.GetByID(id)
	state := auth.ModelStates[reauthModel]
	if state == nil || !state.Quota.Exceeded || time.Until(state.NextRetryAfter) < 4*time.Hour {
		t.Fatalf("state after re-auth = %+v, want the quota cooldown kept", state)
	}
}

func reauthQuota(m *Manager, id, model string, retryAfter time.Duration, credentialScope bool) {
	m.MarkResult(context.Background(), Result{AuthID: id, Provider: "claude", Model: model, RetryAfter: &retryAfter, CredentialScope: credentialScope, Error: &Error{HTTPStatus: http.StatusTooManyRequests, Message: "usage limit reached"}})
}

// wantOnlyQuota checks that the model keeps its quota deadline of about want and nothing of the payment failure.
func wantOnlyQuota(t *testing.T, state *ModelState, want time.Duration) {
	t.Helper()
	if state == nil || !state.Quota.Exceeded {
		t.Fatalf("state = %+v, want the quota cooldown kept", state)
	}
	if left := time.Until(state.NextRetryAfter); left > want || left < want-time.Minute {
		t.Errorf("retry in %v, want about %v", left, want)
	}
}

func TestReauthStripsAPaymentFailureAShortQuotaOverwrote(t *testing.T) {
	const id = "reauth-overwritten"
	m := reauthManager(t, id)
	reauthFailure(m, id, reauthModel, http.StatusForbidden)
	reauthQuota(m, id, reauthModel, 2*time.Minute, false)

	before, _ := m.GetByID(id)
	record, ok := modelCooldownStateRecord(before, reauthModel, before.ModelStates[reauthModel], time.Now())
	if !ok {
		t.Fatal("no record for the cooled model")
	}
	voided := voidPayment(record, time.Now(), time.Now())
	if left := time.Until(voided.NextRetryAfter); left > 2*time.Minute || left <= 0 {
		t.Errorf("stored record retries in %v, want the 429's 2m", left)
	}

	reauthUpdate(t, m, id, "new", "second")
	auth, _ := m.GetByID(id)
	wantOnlyQuota(t, auth.ModelStates[reauthModel], 2*time.Minute)
}

func TestVoidingAPaymentFailureKeepsTheModelsOwnQuotaLayer(t *testing.T) {
	const id = "reauth-independent"
	m := reauthManager(t, id)
	reauthQuota(m, id, reauthModel, 2*time.Hour, false)
	reauthFailure(m, id, reauthModel, http.StatusForbidden)
	reauthQuota(m, id, otherModel, time.Hour, true)

	auth, _ := m.GetByID(id)
	record, ok := modelCooldownStateRecord(auth, reauthModel, auth.ModelStates[reauthModel], time.Now())
	if !ok || record.IndependentState == nil {
		t.Fatalf("record = %+v, want an independent layer", record)
	}
	voided := voidPayment(record, time.Now(), time.Now())
	wantOnlyQuota(t, voided.IndependentState, 2*time.Hour)
}
