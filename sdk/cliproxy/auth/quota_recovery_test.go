package auth

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type recoveryUsageExecutor struct {
	stub429CooldownExecutor
	headroom bool
	during   func()
	usageURL string
	body     string
}

func (e *recoveryUsageExecutor) HttpRequest(_ context.Context, _ *Auth, req *http.Request) (*http.Response, error) {
	if req.URL.String() != e.usageURL {
		return nil, fmt.Errorf("unexpected usage URL %s", req.URL)
	}
	if e.during != nil {
		e.during()
	}
	utilization := 100
	if e.headroom {
		utilization = 0
	}
	body := e.body
	if body == "" {
		body = fmt.Sprintf(`{"five_hour":{"utilization":%d,"resets_at":null},"seven_day":{"utilization":20}}`, utilization)
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
}

func exhaustedProbeManager(t *testing.T) (*Manager, *recoveryUsageExecutor, func()) {
	t.Helper()
	m := NewManager(nil, nil, nil)
	executor := &recoveryUsageExecutor{stub429CooldownExecutor: stub429CooldownExecutor{id: "claude"}, usageURL: claudeUsageURL}
	m.RegisterExecutor(executor)
	if _, err := m.Register(context.Background(), &Auth{ID: "login.json", Provider: "claude", Attributes: map[string]string{"auth_kind": "oauth"}}); err != nil {
		t.Fatalf("Register() error = %v", err)
	}
	exhaust := func() {
		retryAfter := 5 * 24 * time.Hour
		m.MarkResult(context.Background(), Result{
			AuthID: "login.json", Provider: "claude", Model: "claude-probe-model", CredentialScope: true, RetryAfter: &retryAfter,
			Error: &Error{HTTPStatus: http.StatusTooManyRequests, Message: "usage limit reached"},
		})
	}
	exhaust()
	return m, executor, exhaust
}

func TestReconcileQuotaFollowsUpstreamUsage(t *testing.T) {
	for _, test := range []struct {
		name     string
		headroom bool
		race     bool
		cleared  bool
	}{
		{name: "headroom lifts the cooldown", headroom: true, cleared: true},
		{name: "no headroom keeps it"},
		{name: "a 429 during the read wins", headroom: true, race: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			m, executor, exhaust := exhaustedProbeManager(t)
			executor.headroom = test.headroom
			if test.race {
				executor.during = exhaust
			}
			cleared, err := m.ReconcileQuota(context.Background(), "login.json")
			if err != nil || cleared != test.cleared {
				t.Fatalf("ReconcileQuota() = %v, %v, want %v", cleared, err, test.cleared)
			}
			auth, _ := m.GetByID("login.json")
			if cooled := auth.Quota.Exceeded; cooled == test.cleared {
				t.Fatalf("quota exceeded = %v after cleared = %v", cooled, test.cleared)
			}
		})
	}
}

func TestReconcileCodexQuotaFollowsAccountUsage(t *testing.T) {
	for _, test := range []struct {
		name  string
		limit string
		want  bool
	}{
		{"headroom", `"allowed":true,"limit_reached":false,"primary_window":{"used_percent":1},"secondary_window":{"used_percent":20}`, true},
		{"weekly exhausted", `"allowed":true,"limit_reached":false,"primary_window":{"used_percent":1},"secondary_window":{"used_percent":100}`, false},
		{"upstream denies access", `"allowed":false,"limit_reached":true,"primary_window":{"used_percent":1},"secondary_window":{"used_percent":20}`, false},
		{"incomplete account observation", `"allowed":true,"limit_reached":false,"primary_window":{"used_percent":1}`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			m := NewManager(nil, nil, nil)
			m.RegisterExecutor(&recoveryUsageExecutor{
				stub429CooldownExecutor: stub429CooldownExecutor{id: "codex"},
				usageURL:                "https://chatgpt.com/backend-api/wham/usage",
				body:                    `{"rate_limit":{` + test.limit + `}}`,
			})
			const id = "codex-login.json"
			if _, err := m.Register(ctx, &Auth{ID: id, Provider: "codex", Attributes: map[string]string{"auth_kind": "oauth"}}); err != nil {
				t.Fatal(err)
			}
			retryAfter := 5 * 24 * time.Hour
			m.MarkResult(ctx, Result{
				AuthID: id, Provider: "codex", Model: "codex-probe-model", CredentialScope: true, RetryAfter: &retryAfter,
				Error: &Error{HTTPStatus: http.StatusTooManyRequests, Message: "usage limit reached"},
			})
			before, _ := m.GetByID(id)
			if !before.Quota.Exceeded || before.Quota.Reason != "credential_quota" {
				t.Fatalf("no credential cooldown before reconciliation: %+v", before.Quota)
			}
			cleared, err := m.ReconcileQuota(ctx, id)
			if err != nil || cleared != test.want {
				t.Fatalf("ReconcileQuota() = %v, %v, want %v", cleared, err, test.want)
			}
		})
	}
}

func TestOnlyASuccessStartedAfterA429ClearsTheSharedModelCooldown(t *testing.T) {
	for _, after := range []bool{false, true} {
		m := NewManager(nil, nil, nil)
		if _, err := m.Register(context.Background(), &Auth{ID: "login.json", Provider: "claude"}); err != nil {
			t.Fatalf("Register() error = %v", err)
		}
		before := time.Now()
		retryAfter := time.Hour
		m.MarkResult(context.Background(), Result{
			AuthID: "login.json", Provider: "claude", Model: "claude-probe-model", RetryAfter: &retryAfter,
			Error: &Error{HTTPStatus: http.StatusTooManyRequests, Message: "rate limit"},
		})
		auth, _ := m.GetByID("login.json")
		stale := CredentialCooldowns(auth, time.Now(), false)
		started := before
		if after {
			started = time.Now()
		}
		m.MarkResult(context.Background(), Result{AuthID: "login.json", Provider: "claude", Model: "claude-probe-model", Success: true, StartedAt: started})

		merged := MergeCooldownStateRecords(append(m.cooldownStateRecordsSnapshot(), stale...), time.Now())
		cooling := false
		for _, record := range merged {
			cooling = cooling || record.Model == "claude-probe-model" && !record.NextRetryAfter.IsZero()
		}
		if cooling == after {
			t.Errorf("success started after 429 = %v: peer cooldown survives = %v", after, cooling)
		}
	}
}

func TestAClearedAccountWrapKeepsTheModelsOwnCooldownOnAPeer(t *testing.T) {
	m, executor, exhaust := exhaustedProbeManager(t)
	retryAfter := 2 * time.Hour
	m.MarkResult(context.Background(), Result{
		AuthID: "login.json", Provider: "claude", Model: "claude-other-model", RetryAfter: &retryAfter,
		Error: &Error{HTTPStatus: http.StatusNotFound, Message: "model not found"},
	})
	exhaust()
	auth, _ := m.GetByID("login.json")
	stale := CredentialCooldowns(auth, time.Now(), false)
	executor.headroom = true
	if _, err := m.ReconcileQuota(context.Background(), "login.json"); err != nil {
		t.Fatalf("ReconcileQuota() error = %v", err)
	}

	peer := NewManager(nil, nil, nil)
	if _, err := peer.Register(context.Background(), &Auth{ID: "login.json", Provider: "claude"}); err != nil {
		t.Fatalf("Register() error = %v", err)
	}
	peer.SetCooldownStateStore(&recordStore{records: MergeCooldownStateRecords(append(m.cooldownStateRecordsSnapshot(), stale...), time.Now())})
	if err := peer.RestoreCooldownStates(context.Background()); err != nil {
		t.Fatalf("RestoreCooldownStates() error = %v", err)
	}
	restored, _ := peer.GetByID("login.json")
	for key, state := range restored.ModelStates {
		if state.Quota.Reason == "credential_quota" {
			t.Errorf("model %s still carries the cleared account quota", key)
		}
	}
	if restored.Quota.Exceeded && restored.Quota.Reason == "credential_quota" {
		t.Error("account quota restored after being cleared")
	}
}

type recordStore struct{ records []CooldownStateRecord }

func (s *recordStore) Load(context.Context) ([]CooldownStateRecord, error) { return s.records, nil }
func (s *recordStore) Save(context.Context, []CooldownStateRecord) error   { return nil }

// cooldownRecords drops the records that only carry quota clears.
func cooldownRecords(records []CooldownStateRecord) []CooldownStateRecord {
	var out []CooldownStateRecord
	for _, record := range records {
		if !record.NextRetryAfter.IsZero() {
			out = append(out, record)
		}
	}
	return out
}
