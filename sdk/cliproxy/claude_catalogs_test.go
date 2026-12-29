package cliproxy

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	claudeauth "github.com/router-for-me/CLIProxyAPI/v8/internal/claudecatalog"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

type claudeCatalogRoundTripFunc func(*http.Request) (*http.Response, error)

func (f claudeCatalogRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func newClaudeCatalogTestService(t *testing.T, rt http.RoundTripper, now time.Time) (*Service, *coreauth.Manager, *claudeCatalogRefresher) {
	t.Helper()
	m := coreauth.NewManager(nil, nil, nil)
	s := &Service{
		cfg:         &config.Config{},
		coreManager: m,
	}
	r := &claudeCatalogRefresher{
		service:  s,
		cancel:   func() {},
		done:     make(chan struct{}),
		wake:     make(chan struct{}, 1),
		jobs:     make(chan *claudeCatalogJob, 4),
		results:  make(chan *claudeCatalogJob, 4),
		now:      func() time.Time { return now },
		states:   make(map[string]*claudeCatalogState),
		inFlight: make(map[string]*claudeCatalogJob),
	}
	r.removeHook = m.AddHook(r)
	t.Cleanup(r.removeHook)
	s.claudeCatalogs = r
	if rt != nil {
		m.SetRoundTripperProvider(claudeCatalogRTProvider{rt: rt})
	}
	return s, m, r
}

type claudeCatalogRTProvider struct {
	rt http.RoundTripper
}

func (p claudeCatalogRTProvider) RoundTripperFor(*coreauth.Auth) http.RoundTripper { return p.rt }

func claudeJSONResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       http.NoBody,
	}
}

func makeClaudeJSONResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       ioNopCloserString(body),
	}
}

type stringReadCloser struct {
	*strings.Reader
}

func (stringReadCloser) Close() error { return nil }

func ioNopCloserString(s string) stringReadCloser {
	return stringReadCloser{Reader: strings.NewReader(s)}
}

func TestClaudeCatalog_CVPRoutingIsolationAndDeniedAuthPreserved(t *testing.T) {
	now := time.Date(2026, 12, 29, 2, 0, 0, 0, time.UTC)
	var hitsCVP, hitsStd, hitsDenied atomic.Int32
	rt := claudeCatalogRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path != "/v1/models" {
			return makeClaudeJSONResponse(http.StatusNotFound, `{}`), nil
		}
		switch req.Header.Get("Authorization") {
		case "Bearer tok-cvp":
			hitsCVP.Add(1)
			return makeClaudeJSONResponse(http.StatusOK, `{
				"data": [
					{"id":"claude-mythos-5-2","display_name":"Claude Mythos 5.2","line":"mythos","created_at":"2026-11-09T18:30:00Z","max_input_tokens":1000000,"max_tokens":128000,"capabilities":{"image_input":{"supported":true},"effort":{"supported":true,"low":{"supported":true},"medium":{"supported":true},"high":{"supported":true},"xhigh":{"supported":true},"max":{"supported":true}},"thinking":{"supported":true,"types":{"adaptive":{"supported":true},"disabled":{"supported":false}}}}},
					{"id":"claude-mythos-5-1","display_name":"Claude Mythos 5.1","line":"mythos","created_at":"2026-09-01T00:00:00Z","max_input_tokens":1000000,"max_tokens":128000,"capabilities":{"image_input":{"supported":true},"effort":{"supported":true,"low":{"supported":true},"medium":{"supported":true},"high":{"supported":true},"xhigh":{"supported":true},"max":{"supported":true}},"thinking":{"supported":true,"types":{"adaptive":{"supported":true},"disabled":{"supported":false}}}}},
					{"id":"claude-sonnet-5-6","display_name":"Claude Sonnet 5.6","line":"sonnet","max_input_tokens":1000000,"max_tokens":128000}
				],
				"has_more": false
			}`), nil
		case "Bearer tok-std":
			hitsStd.Add(1)
			return makeClaudeJSONResponse(http.StatusOK, `{
				"data": [
					{"id":"claude-sonnet-5-6","display_name":"Claude Sonnet 5.6","line":"sonnet","max_input_tokens":1000000,"max_tokens":128000}
				],
				"has_more": false
			}`), nil
		case "Bearer tok-denied":
			hitsDenied.Add(1)
			return makeClaudeJSONResponse(http.StatusForbidden, `{"error":{"type":"permission_error","message":"oauth_not_allowed_for_organization"}}`), nil
		default:
			return claudeJSONResponse(http.StatusUnauthorized, ""), nil
		}
	})

	s, m, r := newClaudeCatalogTestService(t, rt, now)
	ctx := context.Background()
	exp := now.Add(2 * time.Hour).Format(time.RFC3339)
	authCVP, err := m.Register(ctx, &coreauth.Auth{ID: "test-cvp-mythos", Provider: "claude", Metadata: map[string]any{"access_token": "tok-cvp", "expired": exp}})
	if err != nil {
		t.Fatalf("register cvp: %v", err)
	}
	authStd, err := m.Register(ctx, &coreauth.Auth{ID: "test-std-mythos", Provider: "claude", Metadata: map[string]any{"access_token": "tok-std", "expired": exp}})
	if err != nil {
		t.Fatalf("register std: %v", err)
	}
	authDenied, err := m.Register(ctx, &coreauth.Auth{ID: "test-denied-mythos", Provider: "claude", Metadata: map[string]any{"access_token": "tok-denied", "expired": exp}})
	if err != nil {
		t.Fatalf("register denied: %v", err)
	}
	authAPIKey, err := m.Register(ctx, &coreauth.Auth{ID: "test-apikey-mythos", Provider: "claude", Attributes: map[string]string{"api_key": "sk-ant-api03-test"}})
	if err != nil {
		t.Fatalf("register apikey: %v", err)
	}
	reg := GlobalModelRegistry()
	t.Cleanup(func() {
		reg.UnregisterClient(authCVP.ID)
		reg.UnregisterClient(authStd.ID)
		reg.UnregisterClient(authDenied.ID)
		reg.UnregisterClient(authAPIKey.ID)
	})

	r.reconcile(ctx, now)
	// Drain queued jobs directly so the test is deterministic without sleeps.
	drain := func() {
		for {
			select {
			case job := <-r.jobs:
				_ = r.fetch(job)
				job.cancel()
				r.finish(job, now)
				r.reconcileID(ctx, job.auth.ID, now)
			default:
				return
			}
		}
	}
	drain()

	if _, tracked := r.states[authAPIKey.ID]; tracked {
		t.Fatal("API key Claude auth must be ignored by OAuth catalog refresher")
	}
	if !reg.ClientSupportsModel(authCVP.ID, "claude-mythos-5-2") || !reg.ClientSupportsModel(authCVP.ID, "claude-mythos-5-1") {
		t.Fatal("expected CVP auth to register both Mythos models")
	}
	if reg.ClientSupportsModel(authStd.ID, "claude-mythos-5-2") || reg.ClientSupportsModel(authStd.ID, "claude-mythos-5-1") {
		t.Fatal("non-CVP auth must NOT register Mythos models")
	}
	if reg.ClientSupportsModel(authDenied.ID, "claude-mythos-5-2") {
		t.Fatal("denied auth must NOT register Mythos models")
	}
	gotDenied, _ := m.GetByID(authDenied.ID)
	if gotDenied.Disabled || gotDenied.Status == coreauth.StatusDisabled {
		t.Fatal("HTTP 403 /v1/models must NOT disable the credential")
	}
	if !gotDenied.ClaudeCatalog.Denied() {
		t.Fatal("expected denied catalog marker on HTTP 403 auth")
	}
	// Denied auth must back off for 1h.
	r.reconcileID(ctx, authDenied.ID, now.Add(30*time.Minute))
	if hitsDenied.Load() != 1 {
		t.Fatalf("denied auth re-polled too early: hits=%d, want 1", hitsDenied.Load())
	}
	s.registerModelsForAuth(ctx, gotDenied)
	// Base non-Mythos models remain available on standard auths.
	if !reg.ClientSupportsModel(authStd.ID, "claude-sonnet-5-6") {
		t.Fatal("expected base models to remain registered on non-CVP auth")
	}
}

func TestClaudeCatalog_TransientFailurePreservesModelsAndStaleCommitRejected(t *testing.T) {
	now := time.Date(2026, 12, 29, 2, 0, 0, 0, time.UTC)
	var failNext atomic.Bool
	var mutateDuringFetch atomic.Bool
	var mRef *coreauth.Manager
	rt := claudeCatalogRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if mutateDuringFetch.Load() {
			_, _, _ = mRef.Modify(coreauth.WithSkipPersist(context.Background()), "test-transient", 0, func(cur *coreauth.Auth) error {
				cur.Metadata["access_token"] = "tok-rotated"
				return nil
			})
		}
		if failNext.Load() {
			return makeClaudeJSONResponse(http.StatusInternalServerError, `{"error":"boom"}`), nil
		}
		return makeClaudeJSONResponse(http.StatusOK, `{"data":[{"id":"claude-mythos-5-2","display_name":"Claude Mythos 5.2","line":"mythos","max_input_tokens":1000000,"max_tokens":128000}],"has_more":false}`), nil
	})
	_, m, r := newClaudeCatalogTestService(t, rt, now)
	mRef = m
	ctx := context.Background()
	exp := now.Add(2 * time.Hour).Format(time.RFC3339)
	a, err := m.Register(ctx, &coreauth.Auth{ID: "test-transient", Provider: "claude", Metadata: map[string]any{"access_token": "tok-1", "expired": exp}})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	reg := GlobalModelRegistry()
	t.Cleanup(func() { reg.UnregisterClient(a.ID) })

	prev := claudeauth.NewCatalog([]*registry.ModelInfo{{ID: "claude-mythos-5-2", Type: "claude", OwnedBy: "anthropic"}}, true, now.Add(-4*time.Hour))
	_, _, err = m.Modify(coreauth.WithSkipPersist(ctx), a.ID, a.RegistrationEpoch, func(cur *coreauth.Auth) error {
		cur.ClaudeCatalog = prev
		return nil
	})
	if err != nil {
		t.Fatalf("seed catalog: %v", err)
	}
	failNext.Store(true)
	r.reconcileID(ctx, a.ID, now)
	job := <-r.jobs
	if errFetch := r.fetch(job); errFetch == nil {
		t.Fatal("expected fetch error on HTTP 500")
	}
	job.cancel()
	r.finish(job, now)
	got, _ := m.GetByID(a.ID)
	if got.ClaudeCatalog != prev || !got.HasClaudeCVPEntitlement(now) {
		t.Fatal("transient HTTP 500 must preserve existing ClaudeCatalog")
	}

	// Verify stale discovery result is rejected if credential version changed in flight.
	failNext.Store(false)
	mutateDuringFetch.Store(true)
	r.reconcileID(ctx, a.ID, now.Add(10*time.Minute))
	job2 := <-r.jobs
	if errFetch := r.fetch(job2); errFetch != errClaudeCatalogSuperseded {
		t.Fatalf("expected errClaudeCatalogSuperseded, got %v", errFetch)
	}
	job2.cancel()
}

func TestClaudeCatalog_PerModelCVPVariantsAndUnpairedNonCVPHiding(t *testing.T) {
	now := time.Date(2026, 12, 29, 2, 0, 0, 0, time.UTC)
	rt := claudeCatalogRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		authHeader := req.Header.Get("Authorization")
		switch {
		case req.URL.Path == "/v1/models" && authHeader == "Bearer tok-cvp":
			return makeClaudeJSONResponse(http.StatusOK, `{
				"data": [
					{"id":"claude-mythos-5-2","display_name":"Claude Mythos 5.2","line":"mythos","max_input_tokens":1000000,"max_tokens":128000},
					{"id":"claude-sonnet-5-6","display_name":"Claude Sonnet 5.6","line":"sonnet","max_input_tokens":1000000,"max_tokens":128000},
					{"id":"claude-haiku-4-5-20251001","display_name":"Claude Haiku 4.5","line":"haiku","max_input_tokens":200000,"max_tokens":64000}
				],
				"has_more": false
			}`), nil
		case req.URL.Path == "/api/claude_cli/bootstrap" && authHeader == "Bearer tok-cvp":
			if req.URL.Query().Get("entrypoint") != "cli" || req.URL.Query().Get("program_badges") != "1" {
				t.Fatalf("unexpected bootstrap query: %s", req.URL.RawQuery)
			}
			return makeClaudeJSONResponse(http.StatusOK, `{
				"program_badge_models": [
					{"id":"claude-mythos-5-2","program_badge":{"message":"CVP: Defense Access","variant":"neutral"}},
					{"id":"claude-sonnet-5-6","program_badge":{"message":"CVP: Defense Access","variant":"neutral"}}
				]
			}`), nil
		case req.URL.Path == "/v1/models" && authHeader == "Bearer tok-std":
			return makeClaudeJSONResponse(http.StatusOK, `{
				"data": [
					{"id":"claude-sonnet-5-6","display_name":"Claude Sonnet 5.6","line":"sonnet","max_input_tokens":1000000,"max_tokens":128000},
					{"id":"claude-haiku-4-5-20251001","display_name":"Claude Haiku 4.5","line":"haiku","max_input_tokens":200000,"max_tokens":64000}
				],
				"has_more": false
			}`), nil
		case req.URL.Path == "/api/claude_cli/bootstrap" && authHeader == "Bearer tok-std":
			return makeClaudeJSONResponse(http.StatusOK, `{"program_badge_models":[]}`), nil
		default:
			return makeClaudeJSONResponse(http.StatusNotFound, `{}`), nil
		}
	})

	_, m, r := newClaudeCatalogTestService(t, rt, now)
	ctx := context.Background()
	exp := now.Add(2 * time.Hour).Format(time.RFC3339)
	authCVP, err := m.Register(ctx, &coreauth.Auth{ID: "test-cvp-variants", Provider: "claude", Metadata: map[string]any{"access_token": "tok-cvp", "expired": exp}})
	if err != nil {
		t.Fatalf("register cvp: %v", err)
	}
	authStd, err := m.Register(ctx, &coreauth.Auth{ID: "test-std-variants", Provider: "claude", Metadata: map[string]any{"access_token": "tok-std", "expired": exp}})
	if err != nil {
		t.Fatalf("register std: %v", err)
	}
	reg := GlobalModelRegistry()
	t.Cleanup(func() {
		reg.UnregisterClient(authCVP.ID)
		reg.UnregisterClient(authStd.ID)
	})

	r.reconcile(ctx, now)
	for {
		select {
		case job := <-r.jobs:
			if errFetch := r.fetch(job); errFetch != nil {
				t.Fatalf("fetch %s: %v", job.auth.ID, errFetch)
			}
			job.cancel()
			r.finish(job, now)
			r.reconcileID(ctx, job.auth.ID, now)
		default:
			goto drained
		}
	}
drained:

	if !reg.ClientSupportsModel(authCVP.ID, "claude-sonnet-5-6-cvp") {
		t.Fatal("CVP auth must register claude-sonnet-5-6-cvp")
	}
	if reg.ClientSupportsModel(authCVP.ID, "claude-sonnet-5-6-non-cvp") {
		t.Fatal("CVP auth must NOT register claude-sonnet-5-6-non-cvp")
	}
	if !reg.ClientSupportsModel(authCVP.ID, "claude-haiku-4-5-20251001-non-cvp") {
		t.Fatal("CVP auth must register claude-haiku-4-5-20251001-non-cvp when Haiku lacks a badge")
	}
	if reg.ClientSupportsModel(authCVP.ID, "claude-mythos-5-2-cvp") {
		t.Fatal("Mythos models must NOT gain -cvp variants")
	}
	if !reg.ClientSupportsModel(authStd.ID, "claude-sonnet-5-6-non-cvp") {
		t.Fatal("non-CVP auth must register claude-sonnet-5-6-non-cvp")
	}
	if reg.ClientSupportsModel(authStd.ID, "claude-sonnet-5-6-cvp") {
		t.Fatal("non-CVP auth must NOT register claude-sonnet-5-6-cvp")
	}
	if !reg.ClientSupportsModel(authStd.ID, "claude-haiku-4-5-20251001-non-cvp") {
		t.Fatal("non-CVP auth must register claude-haiku-4-5-20251001-non-cvp")
	}

	listed := make(map[string]bool)
	for _, entry := range reg.GetAvailableModels("claude") {
		if id, ok := entry["id"].(string); ok {
			listed[id] = true
		}
	}
	for _, want := range []string{
		"claude-sonnet-5-6",
		"claude-sonnet-5-6-cvp",
		"claude-sonnet-5-6-non-cvp",
		"claude-haiku-4-5-20251001",
		"claude-mythos-5-2",
	} {
		if !listed[want] {
			t.Fatalf("expected %q in GetAvailableModels(claude), got %v", want, listed)
		}
	}
	if listed["claude-haiku-4-5-20251001-non-cvp"] {
		t.Fatal("unpaired claude-haiku-4-5-20251001-non-cvp must be hidden from GetAvailableModels(claude)")
	}
}
