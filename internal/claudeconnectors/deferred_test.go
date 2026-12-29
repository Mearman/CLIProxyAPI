package claudeconnectors

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// A grant of every connector on a rich account lists far more tool definitions than a model window holds. The one-word request below is what took the fleet down: it must stay small, and the tools must stay reachable.
// newDeferredGateway returns a gateway whose single account offers toolCount large connector tools to the key "allowed", and the names the connector was called with.
func newDeferredGateway(t *testing.T, toolCount int) (*Gateway, *[]string) {
	t.Helper()
	ctx := context.Background()
	manager := coreauth.NewManager(nil, nil, nil)
	if _, err := manager.Register(ctx, &coreauth.Auth{ID: "rich", Provider: "claude", Metadata: map[string]any{"access_token": "sk-ant-oat-rich"}}); err != nil {
		t.Fatal(err)
	}
	cfg := &config.SDKConfig{ClaudeOAuthConnectors: config.ClaudeOAuthConnectorsConfig{ClientKey: "allowed"}}
	gateway := New(manager, func() *config.SDKConfig { return cfg })

	var called []string
	gateway.client.Transport = deferredUpstream(t, toolCount, &called)
	return gateway, &called
}

// deferredUpstream serves one connector with toolCount large tools and records the names it was called with.
func deferredUpstream(t *testing.T, toolCount int, called *[]string) http.RoundTripper {
	t.Helper()
	filler := strings.Repeat("lorem ipsum ", 250)
	var catalog []string
	for i := range toolCount {
		catalog = append(catalog, fmt.Sprintf(`{"name":"op%d","description":"operation number %d. %s","inputSchema":{"type":"object","properties":{"q":{"type":"string"}}}}`, i, i, filler))
	}
	return roundTrip(func(r *http.Request) (*http.Response, error) {
		code, body := http.StatusOK, ""
		switch r.URL.Host {
		case "api.anthropic.com":
			body = `{"data":[{"id":"docs","display_name":"Docs","eligible":true,"default_max_permission":"allow","tools":[]}]}`
		case "mcp-proxy.anthropic.com":
			var msg struct {
				Method string `json:"method"`
				Params struct {
					Name string `json:"name"`
				} `json:"params"`
			}
			if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
				return nil, err
			}
			switch msg.Method {
			case "initialize":
				body = `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25"}}`
			case "notifications/initialized":
				code = http.StatusAccepted
			case "tools/list":
				body = `{"jsonrpc":"2.0","id":1,"result":{"tools":[` + strings.Join(catalog, ",") + `]}}`
			case "tools/call":
				*called = append(*called, msg.Params.Name)
				body = `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"done"}]}}`
			}
		default:
			t.Errorf("unexpected upstream host: %s", r.URL.Host)
		}
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})
}

func TestGrantedKeyDefersConnectorToolsInsteadOfFillingTheContext(t *testing.T) {
	const toolCount = 400
	ctx := context.Background()
	gateway, calledNames := newDeferredGateway(t, toolCount)
	payload := []byte(`{"model":"claude-sonnet-5-5","max_tokens":16,"messages":[{"role":"user","content":"say ok"}]}`)
	prepared, local := gateway.PrepareLocal(ctx, "allowed", payload)
	if local == nil {
		t.Fatal("a granted key lost its connectors")
	}
	tools := ojson.GetBytes(prepared, "tools").Array()
	var loaded, deferred []ojson.Result
	for _, entry := range tools {
		if entry.Get("defer_loading").Bool() {
			deferred = append(deferred, entry)
		} else {
			loaded = append(loaded, entry)
		}
	}
	// What the model sees up front is the non-deferred tools; the deferred ones enter the context only when it searches for them.
	if len(deferred) != toolCount || len(loaded) != 1 || loaded[0].Get("type").String() != ToolSearchType || loaded[0].Get("name").String() != ToolSearchName {
		t.Fatalf("expected %d deferred tools and the tool search tool, got %d deferred and %d loaded", toolCount, len(deferred), len(loaded))
	}
	for _, entry := range loaded {
		if estimate := (len(entry.Raw) + toolOverheadBytes) / bytesPerToken; estimate > InjectedToolBudgetTokens {
			t.Fatalf("the tools loaded up front are about %d tokens, over the %d token budget", estimate, InjectedToolBudgetTokens)
		}
	}
	if ojson.GetBytes(prepared, "mcp_servers").Exists() {
		t.Fatal("the request carries an MCP server")
	}

	var name string
	for _, entry := range deferred {
		if strings.Contains(entry.Get("description").String(), "operation number 137.") {
			name = entry.Get("name").String()
		}
	}
	if name == "" {
		t.Fatal("the deferred tools lost their descriptions, so the API could not search them")
	}
	round := TrackWireTools(ctx)
	ObserveWireTools(round, ojson.NewDoc(prepared), true, nil)
	// The API runs the search itself; the proxy sees the discovered tool called, exactly as it sees an eager one.
	reply := marshal(map[string]any{"type": "message", "stop_reason": "tool_use", "content": []any{
		map[string]any{"type": "server_tool_use", "id": "srvtoolu_1", "name": ToolSearchName, "input": map[string]any{"query": "operation number 137"}},
		map[string]any{"type": "tool_search_tool_result", "tool_use_id": "srvtoolu_1", "content": map[string]any{"type": "tool_search_tool_search_result", "tool_references": []any{map[string]any{"type": "tool_reference", "tool_name": name}}}},
		map[string]any{"type": "tool_use", "name": name, "id": "c1", "input": map[string]any{"q": "x"}},
	}})
	done, err := local.Resolve(round, prepared, reply, true)
	if err != nil || done.Continue == nil || ojson.GetBytes(done.Continue, "messages.2.content.0.content.0.text").String() != "done" {
		t.Fatalf("a tool found by the API's search did not run in the proxy: %v", err)
	}
	if called := *calledNames; len(called) != 1 || called[0] != "op137" {
		t.Fatalf("the connector received %v, want op137", called)
	}
	// The search blocks go back to the API unchanged, as the API requires for the next request.
	if ojson.GetBytes(done.Continue, "messages.1.content.0.type").String() != "server_tool_use" || ojson.GetBytes(done.Continue, "messages.1.content.1.type").String() != "tool_search_tool_result" {
		t.Fatalf("the search blocks were not kept in the assistant turn: %s", ojson.GetBytes(done.Continue, "messages.1.content").Raw)
	}
}

// The catalogue travels in every request, so its size is bounded too: past the byte limit the surplus is dropped and the request stays valid.
func TestDeferredConnectorToolsAreBoundedInBytes(t *testing.T) {
	ctx := context.Background()
	manager := coreauth.NewManager(nil, nil, nil)
	if _, err := manager.Register(ctx, &coreauth.Auth{ID: "rich", Provider: "claude", Metadata: map[string]any{"access_token": "sk-ant-oat-rich"}}); err != nil {
		t.Fatal(err)
	}
	previous := deferredToolByteLimit
	deferredToolByteLimit = 64 << 10
	t.Cleanup(func() { deferredToolByteLimit = previous })
	cfg := &config.SDKConfig{ClaudeOAuthConnectors: config.ClaudeOAuthConnectorsConfig{ClientKey: "allowed"}}
	gateway := New(manager, func() *config.SDKConfig { return cfg })
	filler := strings.Repeat("lorem ipsum ", 250)
	var catalog []string
	for i := range 200 {
		catalog = append(catalog, fmt.Sprintf(`{"name":"op%d","description":"operation %d. %s","inputSchema":{"type":"object"}}`, i, i, filler))
	}
	gateway.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		code, body := http.StatusOK, ""
		switch r.URL.Host {
		case "api.anthropic.com":
			body = `{"data":[{"id":"docs","display_name":"Docs","eligible":true,"default_max_permission":"allow","tools":[]}]}`
		case "mcp-proxy.anthropic.com":
			var msg struct {
				Method string `json:"method"`
			}
			if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
				return nil, err
			}
			switch msg.Method {
			case "initialize":
				body = `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25"}}`
			case "notifications/initialized":
				code = http.StatusAccepted
			case "tools/list":
				body = `{"jsonrpc":"2.0","id":1,"result":{"tools":[` + strings.Join(catalog, ",") + `]}}`
			}
		}
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})
	prepared, local := gateway.PrepareLocal(ctx, "allowed", []byte(`{"messages":[{"role":"user","content":"say ok"}]}`))
	if local == nil {
		t.Fatal("a granted key lost its connectors")
	}
	injected := 0
	for _, entry := range ojson.GetBytes(prepared, "tools").Array() {
		if entry.Get("defer_loading").Bool() {
			injected += len(entry.Raw)
		}
	}
	if injected == 0 || injected > deferredToolByteLimit {
		t.Fatalf("injected %d bytes of deferred tools, want between 1 and %d", injected, deferredToolByteLimit)
	}
}

func TestPrepareLocalSkipsInjectionForEmptyToolsOrToolChoiceNone(t *testing.T) {
	ctx := context.Background()
	manager := coreauth.NewManager(nil, nil, nil)
	if _, err := manager.Register(ctx, &coreauth.Auth{ID: "acct", Provider: "claude", Metadata: map[string]any{"access_token": "sk-ant-oat-1"}}); err != nil {
		t.Fatal(err)
	}
	cfg := &config.SDKConfig{ClaudeOAuthConnectors: config.ClaudeOAuthConnectorsConfig{ClientKey: "allowed"}}
	g := New(manager, func() *config.SDKConfig { return cfg })
	called := false
	g.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		called = true
		return nil, http.ErrNotSupported
	})

	cases := []struct {
		name    string
		payload string
	}{
		{
			name:    "explicit_empty_tools",
			payload: `{"model":"claude-haiku-5-5","tools":[],"messages":[{"role":"user","content":"title"}]}`,
		},
		{
			name:    "tool_choice_none_with_client_tools",
			payload: `{"model":"claude-sonnet-5-5","tools":[{"name":"Bash","input_schema":{"type":"object"}}],"tool_choice":{"type":"none"},"messages":[{"role":"user","content":"hi"}]}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, local := g.PrepareLocal(ctx, "allowed", []byte(tc.payload))
			if local != nil || string(got) != tc.payload {
				t.Fatalf("expected untouched payload and nil local, got local=%v payload=%s", local != nil, got)
			}
			if called {
				t.Fatal("expected zero upstream connector discovery calls")
			}
		})
	}

	t.Run("explicit_empty_tools_still_drops_dangling_remote_reference", func(t *testing.T) {
		payload := `{"tools":[],"messages":[{"role":"assistant","content":[{"type":"tool_search_tool_result","tool_use_id":"s","content":{"type":"tool_search_tool_search_result","tool_references":[{"type":"tool_reference","tool_name":"mcp__cliproxy__gone"},{"type":"tool_reference","tool_name":"client_tool"}]}}]}]}`
		got, local := g.PrepareLocal(ctx, "allowed", []byte(payload))
		if local != nil {
			t.Fatal("expected nil local for explicit empty tools")
		}
		if strings.Contains(string(got), "mcp__cliproxy__gone") || !strings.Contains(string(got), "client_tool") {
			t.Fatalf("expected dangling remote reference dropped while keeping client_tool: %s", got)
		}
		if called {
			t.Fatal("expected zero upstream connector discovery calls")
		}
	})
}
