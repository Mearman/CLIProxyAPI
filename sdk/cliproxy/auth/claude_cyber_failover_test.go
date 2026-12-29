package auth

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	claudeauth "github.com/router-for-me/CLIProxyAPI/v8/internal/claudecatalog"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

type cyberFailoverStatusErr struct {
	code int
	msg  string
}

func (e cyberFailoverStatusErr) Error() string   { return e.msg }
func (e cyberFailoverStatusErr) StatusCode() int { return e.code }

type cyberFailoverExecutor struct {
	mu            sync.Mutex
	calls         []string
	executeFn     func(ctx context.Context, auth *Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (cliproxyexecutor.Response, error)
	executeStream func(ctx context.Context, auth *Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error)
}

func (e *cyberFailoverExecutor) Identifier() string { return "claude" }
func (e *cyberFailoverExecutor) PrepareRequest(*http.Request, *Auth) error {
	return nil
}
func (e *cyberFailoverExecutor) HttpRequest(context.Context, *Auth, *http.Request) (*http.Response, error) {
	return nil, errors.New("not implemented")
}
func (e *cyberFailoverExecutor) Refresh(_ context.Context, auth *Auth) (*Auth, error) {
	return auth, nil
}
func (e *cyberFailoverExecutor) CountTokens(context.Context, *Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{}, nil
}
func (e *cyberFailoverExecutor) Execute(ctx context.Context, auth *Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	e.mu.Lock()
	e.calls = append(e.calls, auth.ID)
	e.mu.Unlock()
	return e.executeFn(ctx, auth, req, opts)
}
func (e *cyberFailoverExecutor) ExecuteStream(ctx context.Context, auth *Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
	e.mu.Lock()
	e.calls = append(e.calls, auth.ID)
	e.mu.Unlock()
	return e.executeStream(ctx, auth, req, opts)
}

func (e *cyberFailoverExecutor) callList() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.calls...)
}

func newCyberFailoverFixture(t *testing.T, rebindOn string) (*Manager, *SessionAffinitySelector, *cyberFailoverExecutor, *Auth, *Auth, *Auth) {
	t.Helper()
	cfg := SessionAffinityConfig{
		Fallback: &FillFirstSelector{},
	}
	if rebindOn != "" {
		cfg.RebindOn = rebindOn
	}
	affinity := NewSessionAffinitySelectorWithConfig(cfg)
	m := NewManager(nil, affinity, nil)
	exec := &cyberFailoverExecutor{}
	m.RegisterExecutor(exec)

	now := time.Now()
	sonnet := &registry.ModelInfo{ID: "claude-sonnet-5-6", Type: "claude", OwnedBy: "anthropic"}
	stdCat := claudeauth.NewCatalog([]*registry.ModelInfo{sonnet}, false, now)
	cvpCat := claudeauth.NewCatalog([]*registry.ModelInfo{
		sonnet,
		{ID: "claude-mythos-5-2", Type: "claude", OwnedBy: "anthropic"},
	}, true, now)

	ctx := context.Background()
	nonCVP1, err := m.Register(ctx, &Auth{ID: "claude-noncvp-1", Provider: "claude", ClaudeCatalog: stdCat, Attributes: map[string]string{"priority": "10"}})
	if err != nil {
		t.Fatalf("register nonCVP1: %v", err)
	}
	nonCVP2, err := m.Register(ctx, &Auth{ID: "claude-noncvp-2", Provider: "claude", ClaudeCatalog: stdCat, Attributes: map[string]string{"priority": "5"}})
	if err != nil {
		t.Fatalf("register nonCVP2: %v", err)
	}
	cvpAuth, err := m.Register(ctx, &Auth{ID: "claude-cvp-1", Provider: "claude", ClaudeCatalog: cvpCat, Attributes: map[string]string{"priority": "1"}})
	if err != nil {
		t.Fatalf("register cvpAuth: %v", err)
	}
	// Restore catalogs after Register clears them when RegistrationEpoch != 0.
	_, _, _ = m.Modify(WithSkipPersist(ctx), nonCVP1.ID, nonCVP1.RegistrationEpoch, func(cur *Auth) error {
		cur.ClaudeCatalog = stdCat
		return nil
	})
	_, _, _ = m.Modify(WithSkipPersist(ctx), nonCVP2.ID, nonCVP2.RegistrationEpoch, func(cur *Auth) error {
		cur.ClaudeCatalog = stdCat
		return nil
	})
	_, _, _ = m.Modify(WithSkipPersist(ctx), cvpAuth.ID, cvpAuth.RegistrationEpoch, func(cur *Auth) error {
		cur.ClaudeCatalog = cvpCat
		return nil
	})
	nonCVP1, _ = m.GetByID(nonCVP1.ID)
	nonCVP2, _ = m.GetByID(nonCVP2.ID)
	cvpAuth, _ = m.GetByID(cvpAuth.ID)

	reg := registry.GetGlobalRegistry()
	reg.RegisterClient(nonCVP1.ID, "claude", []*registry.ModelInfo{sonnet})
	reg.RegisterClient(nonCVP2.ID, "claude", []*registry.ModelInfo{sonnet})
	reg.RegisterClient(cvpAuth.ID, "claude", []*registry.ModelInfo{sonnet, {ID: "claude-mythos-5-2", Type: "claude", OwnedBy: "anthropic"}})
	t.Cleanup(func() {
		reg.UnregisterClient(nonCVP1.ID)
		reg.UnregisterClient(nonCVP2.ID)
		reg.UnregisterClient(cvpAuth.ID)
	})
	return m, affinity, exec, nonCVP1, nonCVP2, cvpAuth
}

func makeStreamChunks(chunks ...cliproxyexecutor.StreamChunk) *cliproxyexecutor.StreamResult {
	ch := make(chan cliproxyexecutor.StreamChunk, len(chunks))
	for _, c := range chunks {
		ch <- c
	}
	close(ch)
	return &cliproxyexecutor.StreamResult{Chunks: ch}
}

func drainStream(t *testing.T, res *cliproxyexecutor.StreamResult) (string, error) {
	t.Helper()
	var out strings.Builder
	var lastErr error
	for chunk := range res.Chunks {
		out.Write(chunk.Payload)
		if chunk.Err != nil {
			lastErr = chunk.Err
		}
	}
	return out.String(), lastErr
}

func TestClaudeCyberFailover_StreamPreContentSSESkipsNonCVPAndRebinds(t *testing.T) {
	m, _, exec, nonCVP1, nonCVP2, cvpAuth := newCyberFailoverFixture(t, "never")
	cyberErr := cyberFailoverStatusErr{code: http.StatusBadRequest, msg: "claude refusal (cyber): Cyber safeguards flagged this message."}
	exec.executeStream = func(_ context.Context, auth *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
		if auth.ID == nonCVP1.ID {
			return makeStreamChunks(
				cliproxyexecutor.StreamChunk{Payload: []byte("event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\"}}\n\n")},
				cliproxyexecutor.StreamChunk{Payload: []byte("event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"refusal\",\"stop_details\":{\"type\":\"refusal\",\"category\":\"cyber\"}}}\n\n")},
				cliproxyexecutor.StreamChunk{Payload: []byte("event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")},
				cliproxyexecutor.StreamChunk{Err: cyberErr},
			), nil
		}
		return makeStreamChunks(
			cliproxyexecutor.StreamChunk{Payload: []byte("event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_ok\"}}\n\n")},
			cliproxyexecutor.StreamChunk{Payload: []byte("event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0}\n\n")},
			cliproxyexecutor.StreamChunk{Payload: []byte("event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")},
		), nil
	}

	ctx := context.Background()
	opts := cliproxyexecutor.Options{Headers: http.Header{"X-Claude-Code-Session-Id": []string{"sess-cyber-stream"}}}
	req := cliproxyexecutor.Request{Model: "claude-sonnet-5-6", Payload: []byte(`{"model":"claude-sonnet-5-6","stream":true}`)}

	res, err := m.ExecuteStream(ctx, []string{"claude"}, req, opts)
	if err != nil {
		t.Fatalf("ExecuteStream() error = %v", err)
	}
	body, streamErr := drainStream(t, res)
	if streamErr != nil {
		t.Fatalf("stream error = %v", streamErr)
	}
	if !strings.Contains(body, "msg_ok") || strings.Contains(body, "msg_1") {
		t.Fatalf("unexpected stream body: %s", body)
	}
	calls := exec.callList()
	wantCalls := []string{nonCVP1.ID, cvpAuth.ID}
	if strings.Join(calls, ",") != strings.Join(wantCalls, ",") {
		t.Fatalf("calls = %v, want %v (must skip %s)", calls, wantCalls, nonCVP2.ID)
	}
	// Non-CVP credential must stay healthy (not cooled down).
	afterNonCVP, _ := m.GetByID(nonCVP1.ID)
	if afterNonCVP.Unavailable || !afterNonCVP.NextRetryAfter.IsZero() {
		t.Fatalf("non-CVP auth must not cool down: unavailable=%v nextRetry=%v", afterNonCVP.Unavailable, afterNonCVP.NextRetryAfter)
	}
	// Next turn in same session must stay bound to CVP auth directly.
	res2, err2 := m.ExecuteStream(ctx, []string{"claude"}, req, opts)
	if err2 != nil {
		t.Fatalf("second ExecuteStream() error = %v", err2)
	}
	if _, streamErr2 := drainStream(t, res2); streamErr2 != nil {
		t.Fatalf("second stream error = %v", streamErr2)
	}
	if got := exec.callList(); len(got) != 3 || got[2] != cvpAuth.ID {
		t.Fatalf("expected second turn pinned to %s, calls=%v", cvpAuth.ID, got)
	}
}

func TestClaudeCyberFailover_NonStreamAndPreStreamAndMidStream(t *testing.T) {
	t.Run("non_stream_execute_fails_over", func(t *testing.T) {
		m, _, exec, nonCVP1, _, cvpAuth := newCyberFailoverFixture(t, "")
		cyberErr := cyberFailoverStatusErr{code: http.StatusBadRequest, msg: "claude refusal (cyber): blocked"}
		exec.executeFn = func(_ context.Context, auth *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
			if auth.ID == nonCVP1.ID {
				return cliproxyexecutor.Response{}, cyberErr
			}
			return cliproxyexecutor.Response{Payload: []byte(`{"id":"msg_cvp","type":"message","stop_reason":"end_turn"}`)}, nil
		}
		opts := cliproxyexecutor.Options{Headers: http.Header{"X-Claude-Code-Session-Id": []string{"sess-nonstream"}}}
		resp, err := m.Execute(context.Background(), []string{"claude"}, cliproxyexecutor.Request{Model: "claude-sonnet-5-6"}, opts)
		if err != nil {
			t.Fatalf("Execute() error = %v", err)
		}
		if !strings.Contains(string(resp.Payload), "msg_cvp") {
			t.Fatalf("unexpected payload: %s", resp.Payload)
		}
		afterNonCVP, _ := m.GetByID(nonCVP1.ID)
		if afterNonCVP.Unavailable || !afterNonCVP.NextRetryAfter.IsZero() {
			t.Fatalf("non-CVP auth must not cool down: unavailable=%v", afterNonCVP.Unavailable)
		}
		// Next turn must hit CVP directly.
		if _, err := m.Execute(context.Background(), []string{"claude"}, cliproxyexecutor.Request{Model: "claude-sonnet-5-6"}, opts); err != nil {
			t.Fatalf("second Execute() error = %v", err)
		}
		if got := exec.callList(); len(got) != 3 || got[1] != cvpAuth.ID || got[2] != cvpAuth.ID {
			t.Fatalf("unexpected calls: %v", got)
		}
	})

	t.Run("pre_stream_http_400_fails_over", func(t *testing.T) {
		m, _, exec, nonCVP1, _, cvpAuth := newCyberFailoverFixture(t, "")
		cyberErr := cyberFailoverStatusErr{code: http.StatusBadRequest, msg: "claude refusal (cyber): blocked"}
		exec.executeStream = func(_ context.Context, auth *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
			if auth.ID == nonCVP1.ID {
				return nil, cyberErr
			}
			return makeStreamChunks(cliproxyexecutor.StreamChunk{Payload: []byte("event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")}), nil
		}
		opts := cliproxyexecutor.Options{Headers: http.Header{"X-Claude-Code-Session-Id": []string{"sess-prestream"}}}
		res, err := m.ExecuteStream(context.Background(), []string{"claude"}, cliproxyexecutor.Request{Model: "claude-sonnet-5-6"}, opts)
		if err != nil {
			t.Fatalf("ExecuteStream() error = %v", err)
		}
		if _, streamErr := drainStream(t, res); streamErr != nil {
			t.Fatalf("stream error = %v", streamErr)
		}
		if got := exec.callList(); len(got) != 2 || got[0] != nonCVP1.ID || got[1] != cvpAuth.ID {
			t.Fatalf("unexpected calls: %v", got)
		}
	})

	t.Run("mid_stream_post_content_unbinds_affinity", func(t *testing.T) {
		m, affinity, exec, nonCVP1, _, _ := newCyberFailoverFixture(t, "never")
		cyberErr := cyberFailoverStatusErr{code: http.StatusBadRequest, msg: "claude refusal (cyber): blocked"}
		exec.executeStream = func(_ context.Context, _ *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
			return makeStreamChunks(
				cliproxyexecutor.StreamChunk{Payload: []byte("event: message_start\ndata: {\"type\":\"message_start\"}\n\n")},
				cliproxyexecutor.StreamChunk{Payload: []byte("event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0}\n\n")},
				cliproxyexecutor.StreamChunk{Err: cyberErr},
			), nil
		}
		opts := cliproxyexecutor.Options{Headers: http.Header{"X-Claude-Code-Session-Id": []string{"sess-midstream"}}}
		res, err := m.ExecuteStream(context.Background(), []string{"claude"}, cliproxyexecutor.Request{Model: "claude-sonnet-5-6"}, opts)
		if err != nil {
			t.Fatalf("ExecuteStream() error = %v", err)
		}
		_, streamErr := drainStream(t, res)
		if streamErr == nil {
			t.Fatal("expected mid-stream cyber refusal error")
		}
		if bound, present := affinity.peekBoundAuthForRequest([]string{"claude"}, "claude-sonnet-5-6", opts); present && bound == nonCVP1.ID {
			t.Fatalf("expected mid-stream cyber refusal to unbind %s", nonCVP1.ID)
		}
	})
}

func TestClaudeCyberFailover_StopCases(t *testing.T) {
	t.Run("cvp_auth_refusal_stops_immediately", func(t *testing.T) {
		m, _, exec, _, _, cvpAuth := newCyberFailoverFixture(t, "")
		cyberErr := cyberFailoverStatusErr{code: http.StatusBadRequest, msg: "claude refusal (cyber): blocked"}
		exec.executeFn = func(_ context.Context, _ *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
			return cliproxyexecutor.Response{}, cyberErr
		}
		opts := cliproxyexecutor.Options{Headers: http.Header{"X-Claude-Code-Session-Id": []string{"sess-cvp-stop"}}}
		_, err := m.Execute(context.Background(), []string{"claude"}, cliproxyexecutor.Request{Model: "claude-mythos-5-2"}, opts)
		if err == nil {
			t.Fatal("expected error from CVP auth refusal")
		}
		if got := exec.callList(); len(got) != 1 || got[0] != cvpAuth.ID {
			t.Fatalf("expected single attempt on %s, got %v", cvpAuth.ID, got)
		}
	})

	t.Run("no_active_cvp_auth_stops_without_rotating_noncvp", func(t *testing.T) {
		m, _, exec, nonCVP1, _, cvpAuth := newCyberFailoverFixture(t, "")
		_, _, _ = m.Modify(WithSkipPersist(context.Background()), cvpAuth.ID, cvpAuth.RegistrationEpoch, func(cur *Auth) error {
			cur.Unavailable = true
			cur.NextRetryAfter = time.Now().Add(time.Hour)
			return nil
		})
		cyberErr := cyberFailoverStatusErr{code: http.StatusBadRequest, msg: "claude refusal (cyber): blocked"}
		exec.executeFn = func(_ context.Context, _ *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
			return cliproxyexecutor.Response{}, cyberErr
		}
		opts := cliproxyexecutor.Options{Headers: http.Header{"X-Claude-Code-Session-Id": []string{"sess-no-cvp"}}}
		_, err := m.Execute(context.Background(), []string{"claude"}, cliproxyexecutor.Request{Model: "claude-sonnet-5-6"}, opts)
		if err == nil {
			t.Fatal("expected error when no active CVP auth exists")
		}
		if got := exec.callList(); len(got) != 1 || got[0] != nonCVP1.ID {
			t.Fatalf("expected single attempt on %s, got %v", nonCVP1.ID, got)
		}
	})

	t.Run("non_cyber_refusal_stops_and_preserves_stream_events", func(t *testing.T) {
		m, _, exec, nonCVP1, _, _ := newCyberFailoverFixture(t, "")
		bioErr := cyberFailoverStatusErr{code: http.StatusBadRequest, msg: "claude refusal (bio): blocked"}
		exec.executeStream = func(_ context.Context, _ *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
			return makeStreamChunks(
				cliproxyexecutor.StreamChunk{Payload: []byte("event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_bio\"}}\n\n")},
				cliproxyexecutor.StreamChunk{Payload: []byte("event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"refusal\",\"stop_details\":{\"type\":\"refusal\",\"category\":\"bio\"}}}\n\n")},
				cliproxyexecutor.StreamChunk{Payload: []byte("event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")},
				cliproxyexecutor.StreamChunk{Err: bioErr},
			), nil
		}
		opts := cliproxyexecutor.Options{Headers: http.Header{"X-Claude-Code-Session-Id": []string{"sess-bio"}}}
		res, err := m.ExecuteStream(context.Background(), []string{"claude"}, cliproxyexecutor.Request{Model: "claude-sonnet-5-6"}, opts)
		if err != nil {
			t.Fatalf("ExecuteStream() error = %v", err)
		}
		body, streamErr := drainStream(t, res)
		if streamErr == nil {
			t.Fatal("expected bio refusal error")
		}
		if !strings.Contains(body, "message_stop") || !strings.Contains(body, "msg_bio") {
			t.Fatalf("expected non-cyber refusal events preserved, got: %s", body)
		}
		if got := exec.callList(); len(got) != 1 || got[0] != nonCVP1.ID {
			t.Fatalf("expected single attempt on %s, got %v", nonCVP1.ID, got)
		}
	})
}

func TestClaudeCVPPerModelRoutingAndFailover(t *testing.T) {
	affinity := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{Fallback: &FillFirstSelector{}})
	m := NewManager(nil, affinity, nil)
	exec := &cyberFailoverExecutor{}
	m.RegisterExecutor(exec)

	now := time.Now()
	sonnet := &registry.ModelInfo{ID: "claude-sonnet-5-6", Type: "claude", OwnedBy: "anthropic"}
	sonnetCVP := &registry.ModelInfo{ID: "claude-sonnet-5-6-cvp", SourceModelID: "claude-sonnet-5-6", Type: "claude", OwnedBy: "anthropic"}
	sonnetNonCVP := &registry.ModelInfo{ID: "claude-sonnet-5-6-non-cvp", SourceModelID: "claude-sonnet-5-6", Type: "claude", OwnedBy: "anthropic"}
	fable := &registry.ModelInfo{ID: "claude-fable-5-2", Type: "claude", OwnedBy: "anthropic"}
	fableNonCVP := &registry.ModelInfo{ID: "claude-fable-5-2-non-cvp", SourceModelID: "claude-fable-5-2", Type: "claude", OwnedBy: "anthropic"}
	cvpBadge := claudeauth.ProgramBadge{Message: "CVP: Defense Access", Variant: "neutral"}

	stdCat := claudeauth.NewCatalogWithProgramBadges([]*registry.ModelInfo{sonnet, fable}, nil, true, false, now)
	cvpCat := claudeauth.NewCatalogWithProgramBadges([]*registry.ModelInfo{sonnet, fable}, map[string]claudeauth.ProgramBadge{
		"claude-sonnet-5-6": cvpBadge,
	}, true, false, now)

	ctx := context.Background()
	nonCVP, err := m.Register(ctx, &Auth{ID: "pm-noncvp", Provider: "claude", ClaudeCatalog: stdCat, Attributes: map[string]string{"priority": "10"}})
	if err != nil {
		t.Fatalf("register nonCVP: %v", err)
	}
	cvpAuth, err := m.Register(ctx, &Auth{ID: "pm-cvp", Provider: "claude", ClaudeCatalog: cvpCat, Attributes: map[string]string{"priority": "1"}})
	if err != nil {
		t.Fatalf("register cvpAuth: %v", err)
	}
	_, _, _ = m.Modify(WithSkipPersist(ctx), nonCVP.ID, nonCVP.RegistrationEpoch, func(cur *Auth) error {
		cur.ClaudeCatalog = stdCat
		return nil
	})
	_, _, _ = m.Modify(WithSkipPersist(ctx), cvpAuth.ID, cvpAuth.RegistrationEpoch, func(cur *Auth) error {
		cur.ClaudeCatalog = cvpCat
		return nil
	})
	reg := registry.GetGlobalRegistry()
	reg.RegisterClient(nonCVP.ID, "claude", []*registry.ModelInfo{sonnet, sonnetNonCVP, fable, fableNonCVP})
	reg.RegisterClient(cvpAuth.ID, "claude", []*registry.ModelInfo{sonnet, sonnetCVP, fable, fableNonCVP})
	t.Cleanup(func() {
		reg.UnregisterClient(nonCVP.ID)
		reg.UnregisterClient(cvpAuth.ID)
	})

	var seenModels []string
	cyberErr := cyberFailoverStatusErr{code: http.StatusBadRequest, msg: "claude refusal (cyber): blocked"}
	exec.executeFn = func(_ context.Context, auth *Auth, req cliproxyexecutor.Request, _ cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
		seenModels = append(seenModels, auth.ID+":"+req.Model)
		if req.Model == "claude-fable-5-2" {
			return cliproxyexecutor.Response{}, cyberErr
		}
		if auth.ID == nonCVP.ID {
			return cliproxyexecutor.Response{}, cyberErr
		}
		return cliproxyexecutor.Response{Payload: []byte(`{"id":"ok"}`)}, nil
	}

	// Explicit -cvp route selects only cvpAuth and strips suffix upstream.
	if _, err := m.Execute(ctx, []string{"claude"}, cliproxyexecutor.Request{Model: "claude-sonnet-5-6-cvp"}, cliproxyexecutor.Options{}); err != nil {
		t.Fatalf("Execute(-cvp) error = %v", err)
	}
	if len(seenModels) != 1 || seenModels[0] != "pm-cvp:claude-sonnet-5-6" {
		t.Fatalf("unexpected -cvp dispatch: %v", seenModels)
	}

	// Explicit -non-cvp route selects only nonCVP, strips suffix upstream, and never fails over to CVP.
	seenModels = nil
	if _, err := m.Execute(ctx, []string{"claude"}, cliproxyexecutor.Request{Model: "claude-sonnet-5-6-non-cvp"}, cliproxyexecutor.Options{}); err == nil {
		t.Fatal("expected -non-cvp cyber refusal not to fail over")
	}
	if len(seenModels) != 1 || seenModels[0] != "pm-noncvp:claude-sonnet-5-6" {
		t.Fatalf("unexpected -non-cvp dispatch: %v", seenModels)
	}

	// Uncovered model (Fable) never fails over even though cvpAuth exists in the pool.
	seenModels = nil
	if _, err := m.Execute(ctx, []string{"claude"}, cliproxyexecutor.Request{Model: "claude-fable-5-2"}, cliproxyexecutor.Options{}); err == nil {
		t.Fatal("expected Fable cyber refusal to stop without failover")
	}
	if len(seenModels) != 1 || seenModels[0] != "pm-noncvp:claude-fable-5-2" {
		t.Fatalf("unexpected Fable dispatch: %v", seenModels)
	}

	// Bootstrap badge lookup: CVP only on -cvp route, never on mixed bare route or -non-cvp.
	if badge, ok := m.ClaudeProgramBadgeForRoute(ctx, "claude-sonnet-5-6-cvp", now); !ok || badge != cvpBadge {
		t.Fatalf("expected CVP badge on -cvp route, got ok=%v badge=%+v", ok, badge)
	}
	if _, ok := m.ClaudeProgramBadgeForRoute(ctx, "claude-sonnet-5-6", now); ok {
		t.Fatal("expected no CVP badge on mixed bare route")
	}
	if _, ok := m.ClaudeProgramBadgeForRoute(ctx, "claude-sonnet-5-6-non-cvp", now); ok {
		t.Fatal("expected no CVP badge on -non-cvp route")
	}

	// Available models list hides unpaired claude-fable-5-2-non-cvp while keeping paired sonnet variants.
	avail := make(map[string]bool)
	for _, entry := range reg.GetAvailableModels("claude") {
		if id, ok := entry["id"].(string); ok {
			avail[id] = true
		}
	}
	if !avail["claude-sonnet-5-6-cvp"] || !avail["claude-sonnet-5-6-non-cvp"] {
		t.Fatalf("expected paired sonnet variants in available models, got %v", avail)
	}
	if avail["claude-fable-5-2-non-cvp"] {
		t.Fatalf("expected unpaired claude-fable-5-2-non-cvp hidden, got %v", avail)
	}
}
