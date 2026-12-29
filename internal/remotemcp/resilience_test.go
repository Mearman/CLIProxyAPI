package remotemcp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/mcpgateway"
	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
)

const searchTool = "mcp__cliproxy__gmail_search_threads"

func expire(g *Gateway) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for key, entry := range g.catalogs {
		entry.expires = time.Time{}
		g.catalogs[key] = entry
	}
}

func TestTheFirstRequestAfterARestartHasTheTools(t *testing.T) {
	f := newFakeGoogle(t)
	g, _ := testGateway(t, f, map[string][]string{"work": {"mcp.gmail"}})
	tools, _ := g.BindTools(context.Background(), "key")
	if !slices.Contains(names(tools), searchTool) {
		t.Fatalf("tools = %v", names(tools))
	}
}

func TestAFailedRefreshKeepsTheLastList(t *testing.T) {
	f := newFakeGoogle(t)
	g, _ := testGateway(t, f, map[string][]string{"work": {"mcp.gmail"}})
	bind(g, "key")
	f.broken.Store(true)
	expire(g)
	if tools := bind(g, "key"); !slices.Contains(names(tools), searchTool) {
		t.Fatalf("tools = %v", names(tools))
	}
}

func TestAHungServerIsListedOnlyOnce(t *testing.T) {
	f := newFakeGoogle(t)
	f.stall = make(chan struct{})
	t.Cleanup(func() { close(f.stall) })
	g, _ := testGateway(t, f, map[string][]string{"work": {"mcp.gmail"}})
	g.BindTools(context.Background(), "key")
	g.mu.Lock()
	for key := range g.inflight {
		g.inflight[key] = time.Now().Add(-time.Hour)
	}
	g.mu.Unlock()
	g.BindTools(context.Background(), "key")
	time.Sleep(200 * time.Millisecond)
	if got := f.requests.Load(); got != 1 {
		t.Fatalf("%d requests are held by the hung server", got)
	}
}

func TestAPreflightFailureDoesNotNarrowTheConsent(t *testing.T) {
	f := newFakeGoogle(t)
	t.Setenv("GOOGLE_OAUTH_CLIENT_ID", "client")
	t.Setenv("GOOGLE_OAUTH_CLIENT_SECRET", "secret")
	cfg := &config.Config{}
	cfg.RemoteMCP = &config.RemoteMCPConfig{
		OAuth:   map[string]config.RemoteMCPOAuth{googleOAuth: {TokenURL: f.URL + "/token", AuthorizationURL: f.URL + "/auth"}},
		Servers: map[string]config.RemoteMCPServer{"busy": {URL: f.URL + "/mcp", OAuth: googleOAuth, Scopes: []string{"busy.scope"}}},
	}
	opened := false
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := Login(ctx, cfg, http.DefaultClient, LoginOptions{OAuth: googleOAuth, Servers: []string{"gmail", "busy"}, Open: func(string) { opened = true }})
	if err == nil || opened {
		t.Fatalf("sign-in went on with error = %v, browser opened = %v", err, opened)
	}
}

func TestAWaiterForARefreshHonoursItsRequest(t *testing.T) {
	f := newFakeGoogle(t)
	release, started := make(chan struct{}), make(chan struct{})
	var once atomic.Bool
	hang := func() {
		if once.CompareAndSwap(false, true) {
			close(started)
		}
		<-release
	}
	f.onRefresh.Store(&hang)
	g, cfg := testGateway(t, f, map[string][]string{"work": {"mcp.gmail"}})
	auth, _ := g.manager.GetByID(cfg.OAuthCapabilityAccounts["work"].CredentialID)
	first := make(chan struct{})
	go func() {
		defer close(first)
		_, _ = g.token(context.Background(), auth)
	}()
	t.Cleanup(func() { close(release); <-first })
	<-started
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan error, 1)
	go func() {
		_, err := g.token(ctx, auth)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a cancelled request still waits for the refresh")
	}
}

// Keeping a replaced refresh token safe across processes is not supported, so it fails plainly. Google does not replace it.
func TestAReplacedRefreshTokenIsRefused(t *testing.T) {
	f := newFakeGoogle(t)
	g, cfg := testGateway(t, f, map[string][]string{"rotate": {"mcp.gmail"}})
	auth, _ := g.manager.GetByID(cfg.OAuthCapabilityAccounts["rotate"].CredentialID)
	token, err := g.token(context.Background(), auth)
	if err == nil || token != "" || !strings.Contains(err.Error(), "replaced the refresh token") {
		t.Fatalf("token = %q, error = %v", token, err)
	}
}

func TestACallAfterAFailedFirstListingListsAgain(t *testing.T) {
	f := newFakeGoogle(t)
	g, _ := testGateway(t, f, map[string][]string{"work": {"mcp.gmail"}})
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { g.ServeClient(w, r, "key") }))
	t.Cleanup(endpoint.Close)
	f.broken.Store(true)
	bind(g, "key")
	f.broken.Store(false)
	session, err := openSession(context.Background(), http.DefaultClient, endpoint.URL, "key")
	if err != nil {
		t.Fatal(err)
	}
	result, err := session.call(context.Background(), searchTool, nil)
	if err != nil || !strings.Contains(string(result), "called search_threads") {
		t.Fatalf("result = %s, error = %v", result, err)
	}
}

func TestAnInvalidScopeAnswerDropsOnlyThatServer(t *testing.T) {
	f := newFakeGoogle(t)
	t.Setenv("GOOGLE_OAUTH_CLIENT_ID", "client")
	t.Setenv("GOOGLE_OAUTH_CLIENT_SECRET", "secret")
	cfg := &config.Config{}
	cfg.RemoteMCP = &config.RemoteMCPConfig{
		OAuth:   map[string]config.RemoteMCPOAuth{googleOAuth: {TokenURL: f.URL + "/token", AuthorizationURL: f.URL + "/auth"}},
		Servers: map[string]config.RemoteMCPServer{"refused": {URL: f.URL + "/mcp", OAuth: googleOAuth, Scopes: []string{"refused.scope"}}},
	}
	var warned []string
	opened := false
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, err := Login(ctx, cfg, http.DefaultClient, LoginOptions{
		OAuth: googleOAuth, Servers: []string{"gmail", "refused"},
		Warn: func(message string) { warned = append(warned, message) },
		// The consent request is all this test needs, so the sign-in is abandoned there.
		Open: func(string) { opened = true; cancel() },
	})
	if !opened || len(warned) != 1 || !strings.Contains(warned[0], "refused") {
		t.Fatalf("opened = %v, warnings = %v, error = %v", opened, warned, err)
	}
}

func TestCachedToken401InvalidatesRefreshesAndRetriesOnce(t *testing.T) {
	var tokenSeq atomic.Int32
	var list401, gmail401 atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			n := tokenSeq.Add(1)
			_, _ = io.WriteString(w, fmt.Sprintf(`{"access_token":"tok-%d","expires_in":3600}`, n))
		case r.URL.Path == "/mcp":
			auth := r.Header.Get("Authorization")
			if auth == "Bearer tok-1" && list401.Load() {
				w.Header().Set("Www-Authenticate", `Bearer error="invalid_token"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			mcpgateway.Serve(w, r, "fake", func(context.Context) []mcpgateway.Tool {
				return []mcpgateway.Tool{{Name: "search_threads", InputSchema: json.RawMessage(`{"type":"object"}`)}}
			}, func(_ context.Context, _ string, _ map[string]json.RawMessage) (json.RawMessage, error) {
				return textResult("ok:" + auth)
			})
		}
	}))
	t.Cleanup(srv.Close)

	f := &fakeGoogle{Server: srv}
	g, _ := testGateway(t, f, map[string][]string{"work": {"mcp.gmail", attachmentReadCapability}})
	now := time.Date(2026, 12, 29, 1, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	g.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	// Prime cache with tok-1.
	tools := bind(g, "key")
	if !slices.Contains(names(tools), searchTool) || tokenSeq.Load() != 1 {
		t.Fatalf("initial bind failed: tools=%v tokens=%d", names(tools), tokenSeq.Load())
	}

	// Reject cached tok-1 on listing: must refresh once to tok-2 and succeed.
	list401.Store(true)
	mu.Lock()
	now = now.Add(catalogTTL + time.Second)
	mu.Unlock()
	bind(g, "key")
	if tokenSeq.Load() != 2 {
		t.Fatalf("expected refresh to tok-2 on 401 during list, tokenSeq=%d", tokenSeq.Load())
	}

	// Reject cached tok-2 on invoke (via HTTP 401 from /mcp): must refresh once to tok-3 and succeed.
	g.mu.Lock()
	g.tokens["mcp-google-work.json"] = accessToken{
		refreshHash: g.tokens["mcp-google-work.json"].refreshHash,
		value:       "tok-stale",
		expires:     now.Add(time.Hour),
	}
	g.mu.Unlock()
	srvInvoke := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			n := tokenSeq.Add(1)
			_, _ = io.WriteString(w, fmt.Sprintf(`{"access_token":"tok-%d","expires_in":3600}`, n))
		case r.URL.Path == "/mcp":
			if r.Header.Get("Authorization") == "Bearer tok-stale" {
				w.Header().Set("Www-Authenticate", `Bearer error="invalid_token"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			mcpgateway.Serve(w, r, "fake", func(context.Context) []mcpgateway.Tool {
				return []mcpgateway.Tool{{Name: "search_threads", InputSchema: json.RawMessage(`{"type":"object"}`)}}
			}, func(_ context.Context, _ string, _ map[string]json.RawMessage) (json.RawMessage, error) {
				return textResult("ok:" + r.Header.Get("Authorization"))
			})
		case strings.Contains(r.URL.Path, "/gmail/v1/"):
			if r.Header.Get("Authorization") == "Bearer tok-3" && gmail401.Load() {
				gmail401.Store(false)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = io.WriteString(w, `{"payload":{"parts":[]}}`)
		}
	}))
	t.Cleanup(srvInvoke.Close)
	cfg := g.config()
	cfg.RemoteMCP.Servers[gmailServer] = config.RemoteMCPServer{URL: srvInvoke.URL + "/mcp"}
	cfg.RemoteMCP.OAuth[googleOAuth] = config.RemoteMCPOAuth{TokenURL: srvInvoke.URL + "/token"}
	g.gmailAPI = srvInvoke.URL

	tools = bind(g, "key")
	res, err := find(t, tools, searchTool).Call(context.Background(), nil)
	if err != nil || !strings.Contains(string(res), "ok:Bearer tok-3") {
		t.Fatalf("invoke retry failed: res=%s err=%v", res, err)
	}

	// Reject cached tok-3 on Gmail REST: must refresh once to tok-4 and succeed.
	gmail401.Store(true)
	listAtt := find(t, tools, "mcp__cliproxy__gmail_list_attachments")
	if _, err = listAtt.Call(context.Background(), map[string]json.RawMessage{"message_id": json.RawMessage(`"m1"`)}); err != nil {
		t.Fatalf("gmail retry failed: %v", err)
	}
	if tokenSeq.Load() != 4 {
		t.Fatalf("expected tokenSeq=4 after gmail 401 refresh, got %d", tokenSeq.Load())
	}
}

func TestPersistent401OnFreshTokenBacksOffWithoutRefreshStormAndResetsOnNewLogin(t *testing.T) {
	var tokenSeq, listHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			n := tokenSeq.Add(1)
			_, _ = io.WriteString(w, fmt.Sprintf(`{"access_token":"fresh-%d","expires_in":3600}`, n))
		case "/mcp":
			var msg struct {
				Method string `json:"method"`
			}
			_ = json.NewDecoder(r.Body).Decode(&msg)
			if msg.Method == "initialize" {
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25"}}`)
				return
			}
			if msg.Method == "notifications/initialized" {
				w.WriteHeader(http.StatusAccepted)
				return
			}
			listHits.Add(1)
			w.Header().Set("Www-Authenticate", `Bearer realm="https://accounts.google.com/", error="invalid_token"`)
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	t.Cleanup(srv.Close)

	f := &fakeGoogle{Server: srv}
	g, cfg := testGateway(t, f, map[string][]string{"work": {"mcp.gmail"}})
	now := time.Date(2026, 12, 29, 1, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	g.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	hook := logtest.NewGlobal()
	defer hook.Reset()
	prevLevel := log.GetLevel()
	log.SetLevel(log.WarnLevel)
	defer log.SetLevel(prevLevel)

	// 1st attempt: fresh token gets 401 -> no extra token refresh, backs off 5m.
	bind(g, "key")
	if tokenSeq.Load() != 1 || listHits.Load() != 1 {
		t.Fatalf("after 1st failure: tokens=%d lists=%d, want 1/1", tokenSeq.Load(), listHits.Load())
	}

	// At 31s (old retry TTL) nothing runs.
	advance(31 * time.Second)
	bind(g, "key")
	if listHits.Load() != 1 {
		t.Fatalf("retried at 31s: lists=%d", listHits.Load())
	}

	// At 5m -> 2nd failure; cached token invalidates once and retries once (lists=3, tokens=2), then backs off 15m.
	advance(5*time.Minute - 31*time.Second)
	bind(g, "key")
	if listHits.Load() != 3 || tokenSeq.Load() != 2 {
		t.Fatalf("at 5m: lists=%d tokens=%d, want 3/2", listHits.Load(), tokenSeq.Load())
	}
	advance(14 * time.Minute)
	bind(g, "key")
	if listHits.Load() != 3 {
		t.Fatalf("retried during 15m backoff: lists=%d", listHits.Load())
	}
	advance(time.Minute)
	bind(g, "key")
	if listHits.Load() != 5 || tokenSeq.Load() != 3 {
		t.Fatalf("did not retry at 15m: lists=%d tokens=%d, want 5/3", listHits.Load(), tokenSeq.Load())
	}
	advance(29 * time.Minute)
	bind(g, "key")
	if listHits.Load() != 5 {
		t.Fatalf("retried during 30m backoff: lists=%d", listHits.Load())
	}
	advance(time.Minute)
	bind(g, "key")
	if listHits.Load() != 7 || tokenSeq.Load() != 4 {
		t.Fatalf("did not retry at 30m: lists=%d tokens=%d, want 7/4", listHits.Load(), tokenSeq.Load())
	}
	advance(59 * time.Minute)
	bind(g, "key")
	if listHits.Load() != 7 {
		t.Fatalf("retried during 1h backoff: lists=%d", listHits.Load())
	}
	advance(time.Minute)
	bind(g, "key")
	// Token #4 (fetched at 50m) expired at 105m, so 110m gets fresh Token #5 (no double list retry).
	if listHits.Load() != 8 || tokenSeq.Load() != 5 {
		t.Fatalf("did not retry at 1h: lists=%d tokens=%d, want 8/5", listHits.Load(), tokenSeq.Load())
	}

	warnings := 0
	for _, entry := range hook.AllEntries() {
		if entry.Level == log.WarnLevel && strings.Contains(entry.Message, "invalid_token") {
			warnings++
		}
	}
	if warnings != 1 {
		t.Fatalf("expected 1 warning for repeated identical 401 failures, got %d", warnings)
	}

	// Re-login (new refresh_token) immediately bypasses 1h backoff and refreshes once without double retry.
	auth, _ := g.manager.GetByID(cfg.OAuthCapabilityAccounts["work"].CredentialID)
	updated := auth.Clone()
	updated.Metadata["refresh_token"] = "work-relogin"
	if _, err := g.manager.Update(context.Background(), updated); err != nil {
		t.Fatal(err)
	}
	bind(g, "key")
	if listHits.Load() != 9 || tokenSeq.Load() != 6 {
		t.Fatalf("expected immediate single retry after refresh_token change, lists=%d tokens=%d, want 9/6", listHits.Load(), tokenSeq.Load())
	}
}

func TestTransient5xxBacksOffExponentiallyAndKeepsLastGoodList(t *testing.T) {
	f := newFakeGoogle(t)
	g, _ := testGateway(t, f, map[string][]string{"work": {"mcp.gmail"}})
	now := time.Date(2026, 12, 29, 1, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	g.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	bind(g, "key")
	base := f.requests.Load()
	f.broken.Store(true)
	expire(g)

	// Failure 1 -> 30s backoff.
	if tools := bind(g, "key"); !slices.Contains(names(tools), searchTool) {
		t.Fatalf("lost tools on transient failure: %v", names(tools))
	}
	after1 := f.requests.Load()
	if after1 <= base {
		t.Fatal("expected failed refresh attempt")
	}

	advance(29 * time.Second)
	bind(g, "key")
	if f.requests.Load() != after1 {
		t.Fatal("retried before 30s backoff elapsed")
	}
	advance(time.Second)
	bind(g, "key")
	after2 := f.requests.Load()
	if after2 <= after1 {
		t.Fatal("did not retry after 30s backoff")
	}

	// Failure 2 -> 1m backoff.
	advance(59 * time.Second)
	bind(g, "key")
	if f.requests.Load() != after2 {
		t.Fatal("retried before 1m backoff elapsed")
	}
	advance(time.Second)
	bind(g, "key")
	after3 := f.requests.Load()
	if after3 <= after2 {
		t.Fatal("did not retry after 1m backoff")
	}

	// Failure 3 -> 2m backoff.
	advance(time.Minute + 59*time.Second)
	bind(g, "key")
	if f.requests.Load() != after3 {
		t.Fatal("retried before 2m backoff elapsed")
	}
	advance(time.Second)
	bind(g, "key")
	if f.requests.Load() <= after3 {
		t.Fatal("did not retry after 2m backoff")
	}
}
