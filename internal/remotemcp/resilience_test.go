package remotemcp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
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
