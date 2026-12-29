package claudeconnectors

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
)

func newResilienceGateway(t *testing.T, auth *coreauth.Auth, clock *time.Time, clockMu *sync.Mutex) *Gateway {
	t.Helper()
	manager := coreauth.NewManager(nil, nil, nil)
	if _, err := manager.Register(context.Background(), auth); err != nil {
		t.Fatal(err)
	}
	cfg := &config.SDKConfig{ClaudeOAuthConnectors: config.ClaudeOAuthConnectorsConfig{
		ClientKey: "allowed",
		Artifacts: true,
	}}
	g := New(manager, func() *config.SDKConfig { return cfg })
	g.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return *clock
	}
	return g
}

func rpcMethod(r *http.Request) string {
	var msg struct {
		Method string `json:"method"`
	}
	_ = json.NewDecoder(r.Body).Decode(&msg)
	return msg.Method
}

func TestWarmCacheServesStaleToolsWhileRefreshingInBackground(t *testing.T) {
	now := time.Date(2026, 12, 29, 1, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}
	auth := &coreauth.Auth{ID: "acct", Provider: "claude", Metadata: map[string]any{"access_token": "sk-ant-oat-1"}}
	g := newResilienceGateway(t, auth, &now, &mu)

	started := make(chan struct{}, 1)
	release := make(chan struct{})
	var blockRefresh atomic.Bool
	var listCalls atomic.Int32
	g.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "api.anthropic.com" && r.URL.Path == "/v1/mcp_servers" {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"data":[{"id":"ok","display_name":"OK","eligible":true,"default_max_permission":"allow","tools":[]}]}`)), Header: make(http.Header)}, nil
		}
		if r.URL.Host == "api.anthropic.com" && r.URL.Path == "/api/artifacts/mcp" {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"list_artifacts","inputSchema":{"type":"object"}}]}}`)), Header: make(http.Header)}, nil
		}
		switch rpcMethod(r) {
		case "initialize":
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25"}}`)), Header: make(http.Header)}, nil
		case "notifications/initialized":
			return &http.Response{StatusCode: http.StatusAccepted, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
		case "tools/list":
			call := listCalls.Add(1)
			if blockRefresh.Load() {
				select {
				case started <- struct{}{}:
				default:
				}
				<-release
			}
			toolName := "old_tool"
			if call >= 2 {
				toolName = "new_tool"
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"` + toolName + `","inputSchema":{"type":"object"}}]}}`)), Header: make(http.Header)}, nil
		}
		return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
	})

	initial := g.tools(context.Background(), "allowed")
	if !hasUpstreamTool(initial, "old_tool") || !hasUpstreamTool(initial, "list_artifacts") {
		t.Fatalf("expected initial tools, got %v", upstreamNames(initial))
	}

	blockRefresh.Store(true)
	advance(catalogTTL + time.Second)
	stale := g.tools(context.Background(), "allowed")
	if !hasUpstreamTool(stale, "old_tool") {
		t.Fatalf("expected stale tools returned immediately, got %v", upstreamNames(stale))
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("background refresh did not start")
	}
	close(release)
	g.listing.Wait()

	refreshed := g.tools(context.Background(), "allowed")
	if !hasUpstreamTool(refreshed, "new_tool") {
		t.Fatalf("expected refreshed tools after background completion, got %v", upstreamNames(refreshed))
	}
}

func TestSingle401ConnectorBacksOffWithoutCollapsingHealthySources(t *testing.T) {
	now := time.Date(2026, 12, 29, 1, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}
	auth := &coreauth.Auth{ID: "acct", Provider: "claude", Metadata: map[string]any{"access_token": "sk-ant-oat-1"}}
	g := newResilienceGateway(t, auth, &now, &mu)

	var catalogHits, badHits, goodHits, artifactHits atomic.Int32
	g.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.URL.Path == "/v1/mcp_servers":
			catalogHits.Add(1)
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"data":[` +
				`{"id":"bad","display_name":"Bad","eligible":true,"default_max_permission":"allow","tools":[]},` +
				`{"id":"good","display_name":"Good","eligible":true,"default_max_permission":"allow","tools":[]}]}`)), Header: make(http.Header)}, nil
		case r.URL.Path == "/api/artifacts/mcp":
			artifactHits.Add(1)
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"list_artifacts","inputSchema":{"type":"object"}}]}}`)), Header: make(http.Header)}, nil
		case r.URL.Path == "/v1/mcp/bad":
			badHits.Add(1)
			return &http.Response{StatusCode: http.StatusUnauthorized, Body: io.NopCloser(strings.NewReader(`{"error":"invalid"}`)), Header: make(http.Header)}, nil
		case r.URL.Path == "/v1/mcp/good":
			switch rpcMethod(r) {
			case "initialize":
				goodHits.Add(1)
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25"}}`)), Header: make(http.Header)}, nil
			case "notifications/initialized":
				return &http.Response{StatusCode: http.StatusAccepted, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
			case "tools/list":
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"search","inputSchema":{"type":"object"}}]}}`)), Header: make(http.Header)}, nil
			}
		}
		return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
	})

	hook := logtest.NewGlobal()
	defer hook.Reset()
	prevLevel := log.GetLevel()
	log.SetLevel(log.WarnLevel)
	defer log.SetLevel(prevLevel)

	got := g.tools(context.Background(), "allowed")
	g.listing.Wait()
	if !hasUpstreamTool(got, "search") || !hasUpstreamTool(got, "list_artifacts") {
		t.Fatalf("healthy tools missing: %v", upstreamNames(got))
	}
	if badHits.Load() != 1 || goodHits.Load() != 1 || catalogHits.Load() != 1 || artifactHits.Load() != 1 {
		t.Fatalf("initial hits bad=%d good=%d catalog=%d artifact=%d", badHits.Load(), goodHits.Load(), catalogHits.Load(), artifactHits.Load())
	}

	// After 30s (old broken TTL) nothing should re-hit.
	advance(31 * time.Second)
	g.tools(context.Background(), "allowed")
	g.listing.Wait()
	if badHits.Load() != 1 || goodHits.Load() != 1 || catalogHits.Load() != 1 || artifactHits.Load() != 1 {
		t.Fatalf("31s hits bad=%d good=%d catalog=%d artifact=%d, want all 1", badHits.Load(), goodHits.Load(), catalogHits.Load(), artifactHits.Load())
	}

	// Step through 401 backoff: 5m, then 15m, then 30m, then 1h.
	advance(5*time.Minute - 31*time.Second)
	g.tools(context.Background(), "allowed")
	g.listing.Wait()
	if badHits.Load() != 2 {
		t.Fatalf("after 5m badHits = %d, want 2", badHits.Load())
	}
	if goodHits.Load() != 2 || catalogHits.Load() != 2 || artifactHits.Load() != 2 {
		t.Fatalf("after 5m healthy hits good=%d catalog=%d artifact=%d, want 2", goodHits.Load(), catalogHits.Load(), artifactHits.Load())
	}

	// Next 401 failure backs off for 15m; at 5m it must not retry.
	advance(5 * time.Minute)
	g.tools(context.Background(), "allowed")
	g.listing.Wait()
	if badHits.Load() != 2 {
		t.Fatalf("at 5m of 15m backoff badHits = %d, want 2", badHits.Load())
	}
	advance(10 * time.Minute)
	g.tools(context.Background(), "allowed")
	g.listing.Wait()
	if badHits.Load() != 3 {
		t.Fatalf("at 15m badHits = %d, want 3", badHits.Load())
	}

	// Third 401 backs off 30m; at 29m still skipped, at 30m retried.
	advance(29 * time.Minute)
	g.tools(context.Background(), "allowed")
	g.listing.Wait()
	if badHits.Load() != 3 {
		t.Fatalf("at 29m of 30m backoff badHits = %d, want 3", badHits.Load())
	}
	advance(time.Minute)
	g.tools(context.Background(), "allowed")
	g.listing.Wait()
	if badHits.Load() != 4 {
		t.Fatalf("at 30m badHits = %d, want 4", badHits.Load())
	}

	// Fourth 401 backs off 1h; at 59m still skipped, at 60m retried.
	advance(59 * time.Minute)
	g.tools(context.Background(), "allowed")
	g.listing.Wait()
	if badHits.Load() != 4 {
		t.Fatalf("at 59m of 1h backoff badHits = %d, want 4", badHits.Load())
	}
	advance(time.Minute)
	g.tools(context.Background(), "allowed")
	g.listing.Wait()
	if badHits.Load() != 5 {
		t.Fatalf("at 1h badHits = %d, want 5", badHits.Load())
	}

	warnings := 0
	for _, entry := range hook.AllEntries() {
		if entry.Level == log.WarnLevel && strings.Contains(entry.Message, "connector bad") {
			warnings++
		}
	}
	if warnings != 1 {
		t.Fatalf("expected 1 warning for repeated identical 401 failures, got %d", warnings)
	}
}

func TestTokenRotationServesStaleAndResetsBackoff(t *testing.T) {
	now := time.Date(2026, 12, 29, 1, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	auth := &coreauth.Auth{ID: "acct", Provider: "claude", Metadata: map[string]any{"access_token": "sk-ant-oat-old"}}
	g := newResilienceGateway(t, auth, &now, &mu)

	var listHits atomic.Int32
	g.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		token := r.Header.Get("Authorization")
		if r.URL.Path == "/v1/mcp_servers" {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"data":[{"id":"c1","display_name":"C1","eligible":true,"default_max_permission":"allow","tools":[]}]}`)), Header: make(http.Header)}, nil
		}
		if r.URL.Path == "/api/artifacts/mcp" {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"list_artifacts","inputSchema":{"type":"object"}}]}}`)), Header: make(http.Header)}, nil
		}
		if token == "Bearer sk-ant-oat-old" {
			return &http.Response{StatusCode: http.StatusUnauthorized, Body: io.NopCloser(strings.NewReader(`{}`)), Header: make(http.Header)}, nil
		}
		switch rpcMethod(r) {
		case "initialize":
			listHits.Add(1)
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25"}}`)), Header: make(http.Header)}, nil
		case "notifications/initialized":
			return &http.Response{StatusCode: http.StatusAccepted, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
		case "tools/list":
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"recovered","inputSchema":{"type":"object"}}]}}`)), Header: make(http.Header)}, nil
		}
		return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
	})

	initial := g.tools(context.Background(), "allowed")
	g.listing.Wait()
	if !hasUpstreamTool(initial, "list_artifacts") {
		t.Fatalf("expected artifact tools on initial call, got %v", upstreamNames(initial))
	}

	// Rotate token without advancing clock; backoff must reset and serve stale artifacts immediately.
	rotated := auth.Clone()
	rotated.Metadata["access_token"] = "sk-ant-oat-new"
	if _, err := g.manager.Update(context.Background(), rotated); err != nil {
		t.Fatal(err)
	}
	duringRefresh := g.tools(context.Background(), "allowed")
	if !hasUpstreamTool(duringRefresh, "list_artifacts") {
		t.Fatalf("expected stale artifact tools during token rotation refresh, got %v", upstreamNames(duringRefresh))
	}
	g.listing.Wait()
	after := g.tools(context.Background(), "allowed")
	if !hasUpstreamTool(after, "recovered") || listHits.Load() != 1 {
		t.Fatalf("expected recovered tool after rotation (hits=%d), got %v", listHits.Load(), upstreamNames(after))
	}
}

func TestConcurrentCallersCoalesceToOneListingPerSource(t *testing.T) {
	now := time.Date(2026, 12, 29, 1, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	auth := &coreauth.Auth{ID: "acct", Provider: "claude", Metadata: map[string]any{"access_token": "sk-ant-oat-1"}}
	g := newResilienceGateway(t, auth, &now, &mu)

	gate := make(chan struct{})
	var catalogCalls, toolCalls atomic.Int32
	g.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/v1/mcp_servers":
			catalogCalls.Add(1)
			<-gate
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"data":[{"id":"c1","display_name":"C1","eligible":true,"default_max_permission":"allow","tools":[]}]}`)), Header: make(http.Header)}, nil
		case "/api/artifacts/mcp":
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"list_artifacts","inputSchema":{"type":"object"}}]}}`)), Header: make(http.Header)}, nil
		case "/v1/mcp/c1":
			switch rpcMethod(r) {
			case "initialize":
				toolCalls.Add(1)
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25"}}`)), Header: make(http.Header)}, nil
			case "notifications/initialized":
				return &http.Response{StatusCode: http.StatusAccepted, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
			case "tools/list":
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"op","inputSchema":{"type":"object"}}]}}`)), Header: make(http.Header)}, nil
			}
		}
		return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
	})

	var wg sync.WaitGroup
	results := make([][]target, 8)
	for i := range results {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx] = g.tools(context.Background(), "allowed")
		}(i)
	}
	// Release once the single in-flight catalog listing is registered.
	deadline := time.Now().Add(2 * time.Second)
	for {
		g.mu.Lock()
		_, running := g.inflight[connectorListKey("acct")]
		g.mu.Unlock()
		if running || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	close(gate)
	wg.Wait()
	g.listing.Wait()
	if catalogCalls.Load() != 1 || toolCalls.Load() != 1 {
		t.Fatalf("expected coalesced single listing (catalog=%d tools=%d)", catalogCalls.Load(), toolCalls.Load())
	}
	for i, res := range results {
		if !hasUpstreamTool(res, "op") {
			t.Fatalf("caller %d missing tool op: %v", i, upstreamNames(res))
		}
	}
}

func TestHungConnectorWaitIsBoundedAndSingleFlight(t *testing.T) {
	now := time.Date(2026, 12, 29, 1, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	auth := &coreauth.Auth{ID: "acct", Provider: "claude", Metadata: map[string]any{"access_token": "sk-ant-oat-1"}}
	g := newResilienceGateway(t, auth, &now, &mu)
	g.firstListWait = 50 * time.Millisecond

	hungStarted := make(chan struct{})
	releaseHung := make(chan struct{})
	t.Cleanup(func() {
		close(releaseHung)
		g.listing.Wait()
	})
	var hungHits atomic.Int32
	g.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/v1/mcp_servers":
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"data":[` +
				`{"id":"hung","display_name":"Hung","eligible":true,"default_max_permission":"allow","tools":[]},` +
				`{"id":"fast","display_name":"Fast","eligible":true,"default_max_permission":"allow","tools":[]}]}`)), Header: make(http.Header)}, nil
		case "/api/artifacts/mcp":
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"list_artifacts","inputSchema":{"type":"object"}}]}}`)), Header: make(http.Header)}, nil
		case "/v1/mcp/hung":
			if hungHits.Add(1) == 1 {
				close(hungStarted)
			}
			<-releaseHung
			return &http.Response{StatusCode: http.StatusInternalServerError, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
		case "/v1/mcp/fast":
			switch rpcMethod(r) {
			case "initialize":
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25"}}`)), Header: make(http.Header)}, nil
			case "notifications/initialized":
				return &http.Response{StatusCode: http.StatusAccepted, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
			case "tools/list":
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"fast_op","inputSchema":{"type":"object"}}]}}`)), Header: make(http.Header)}, nil
			}
		}
		return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
	})

	first := g.tools(context.Background(), "allowed")
	<-hungStarted
	if !hasUpstreamTool(first, "fast_op") || !hasUpstreamTool(first, "list_artifacts") {
		t.Fatalf("hung connector blocked healthy tools: %v", upstreamNames(first))
	}

	// Advance mock clock past firstListWait: subsequent requests return immediately without waiting or spawning another request.
	mu.Lock()
	now = now.Add(time.Minute)
	mu.Unlock()
	start := time.Now()
	second := g.tools(context.Background(), "allowed")
	if elapsed := time.Since(start); elapsed > 20*time.Millisecond {
		t.Fatalf("subsequent call waited %v for already-hung connector", elapsed)
	}
	if !hasUpstreamTool(second, "fast_op") || hungHits.Load() != 1 {
		t.Fatalf("expected fast_op and single hung request (hits=%d), got %v", hungHits.Load(), upstreamNames(second))
	}
}

func TestCancelledCallerUnblocksWhileBackgroundListingPopulatesCache(t *testing.T) {
	now := time.Date(2026, 12, 29, 1, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	auth := &coreauth.Auth{ID: "acct", Provider: "claude", Metadata: map[string]any{"access_token": "sk-ant-oat-1"}}
	g := newResilienceGateway(t, auth, &now, &mu)

	started := make(chan struct{})
	release := make(chan struct{})
	var catalogCalls atomic.Int32
	g.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/v1/mcp_servers":
			if catalogCalls.Add(1) == 1 {
				close(started)
				<-release
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"data":[{"id":"c1","display_name":"C1","eligible":true,"default_max_permission":"allow","tools":[]}]}`)), Header: make(http.Header)}, nil
		case "/api/artifacts/mcp":
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"list_artifacts","inputSchema":{"type":"object"}}]}}`)), Header: make(http.Header)}, nil
		case "/v1/mcp/c1":
			switch rpcMethod(r) {
			case "initialize":
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25"}}`)), Header: make(http.Header)}, nil
			case "notifications/initialized":
				return &http.Response{StatusCode: http.StatusAccepted, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
			case "tools/list":
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"cached_op","inputSchema":{"type":"object"}}]}}`)), Header: make(http.Header)}, nil
			}
		}
		return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan []target, 1)
	go func() {
		done <- g.tools(ctx, "allowed")
	}()
	<-started
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled caller did not unblock promptly")
	}

	close(release)
	g.listing.Wait()

	next := g.tools(context.Background(), "allowed")
	g.listing.Wait()
	if !hasUpstreamTool(next, "cached_op") || catalogCalls.Load() != 1 {
		t.Fatalf("expected background listing to populate cache (calls=%d), got %v", catalogCalls.Load(), upstreamNames(next))
	}
}

func hasUpstreamTool(tools []target, want string) bool {
	for _, entry := range tools {
		if entry.upstreamName == want {
			return true
		}
	}
	return false
}

func upstreamNames(tools []target) []string {
	out := make([]string, 0, len(tools))
	for _, entry := range tools {
		out = append(out, entry.upstreamName)
	}
	return out
}
