package remotemcp

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

const searchTool = "mcp__cliproxy__gmail_search_threads"

// flakyStore fails saves on demand.
type flakyStore struct {
	failing atomic.Bool
	// saved is the refresh token of the last successful save.
	saved atomic.Value
}

func (s *flakyStore) List(context.Context) ([]*coreauth.Auth, error) { return nil, nil }
func (s *flakyStore) Delete(context.Context, string) error           { return nil }
func (s *flakyStore) Save(_ context.Context, auth *coreauth.Auth) (string, error) {
	if s.failing.Load() {
		return "", errors.New("store is down")
	}
	s.saved.Store(metadata(auth, "refresh_token"))
	return "", nil
}

func storedToken(t *testing.T, g *Gateway, id string) string {
	t.Helper()
	auth, found := g.manager.GetByID(id)
	if !found {
		t.Fatalf("no record %s", id)
	}
	return metadata(auth, "refresh_token")
}

func refreshNow(t *testing.T, g *Gateway, id string) (string, error) {
	t.Helper()
	g.mu.Lock()
	clear(g.tokens)
	g.mu.Unlock()
	auth, _ := g.manager.GetByID(id)
	return g.token(context.Background(), auth)
}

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

func TestARotatedTokenSurvivesAFailedSave(t *testing.T) {
	f := newFakeGoogle(t)
	g, cfg := testGateway(t, f, map[string][]string{"rotate": {"mcp.gmail"}})
	store := &flakyStore{}
	g.manager.SetStore(store)
	id := cfg.OAuthCapabilityAccounts["rotate"].CredentialID
	store.failing.Store(true)
	if _, err := refreshNow(t, g, id); err != nil {
		t.Fatal(err)
	}
	// The replaced token must be the one used next, although it is not stored yet.
	if got, err := refreshNow(t, g, id); err != nil || got != "access-rotated" {
		t.Fatalf("access token = %q, error = %v", got, err)
	}
	store.failing.Store(false)
	if _, err := refreshNow(t, g, id); err != nil {
		t.Fatal(err)
	}
	if got := store.saved.Load(); got != "rotated" {
		t.Fatalf("the store holds %v", got)
	}
}

func TestARefreshDoesNotOverwriteANewSignIn(t *testing.T) {
	f := newFakeGoogle(t)
	g, cfg := testGateway(t, f, map[string][]string{"rotate": {"mcp.gmail"}})
	id := cfg.OAuthCapabilityAccounts["rotate"].CredentialID
	signedIn := func() {
		auth, _ := g.manager.GetByID(id)
		auth.Metadata["refresh_token"] = "new-sign-in"
		if _, err := g.manager.Update(context.Background(), auth); err != nil {
			t.Error(err)
		}
	}
	f.onRefresh.Store(&signedIn)
	if _, err := refreshNow(t, g, id); err != nil {
		t.Fatal(err)
	}
	if got := storedToken(t, g, id); got != "new-sign-in" {
		t.Fatalf("stored refresh token = %q", got)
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
