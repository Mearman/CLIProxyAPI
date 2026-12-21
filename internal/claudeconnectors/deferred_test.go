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
func TestGrantedKeyKeepsAPlainRequestWithinTheToolBudget(t *testing.T) {
	const toolCount = 400
	ctx := context.Background()
	manager := coreauth.NewManager(nil, nil, nil)
	if _, err := manager.Register(ctx, &coreauth.Auth{ID: "rich", Provider: "claude", Metadata: map[string]any{"access_token": "sk-ant-oat-rich"}}); err != nil {
		t.Fatal(err)
	}
	cfg := &config.SDKConfig{ClaudeOAuthConnectors: config.ClaudeOAuthConnectorsConfig{ClientKey: "allowed"}}
	gateway := New(manager, func() *config.SDKConfig { return cfg })

	filler := strings.Repeat("lorem ipsum ", 250)
	var catalog []string
	for i := range toolCount {
		catalog = append(catalog, fmt.Sprintf(`{"name":"op%d","description":"operation number %d. %s","inputSchema":{"type":"object","properties":{"q":{"type":"string"}}}}`, i, i, filler))
	}
	var called []string
	gateway.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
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
				called = append(called, msg.Params.Name)
				body = `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"done"}]}}`
			}
		default:
			t.Errorf("unexpected upstream host: %s", r.URL.Host)
		}
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})

	payload := []byte(`{"model":"claude-sonnet-5-5","max_tokens":16,"messages":[{"role":"user","content":"say ok"}]}`)
	prepared, local := gateway.PrepareLocal(ctx, "allowed", payload)
	if local == nil {
		t.Fatal("a granted key lost its connectors")
	}
	if limit := InjectedToolBudgetTokens * bytesPerToken; len(prepared) > limit {
		t.Fatalf("a one-word request grew to %d bytes with %d tools available, over the %d byte budget", len(prepared), toolCount, limit)
	}
	tools := ojson.GetBytes(prepared, "tools").Array()
	if len(tools) != 2 || tools[0].Get("name").String() != SearchToolName || tools[1].Get("name").String() != CallToolName {
		t.Fatalf("expected only the search and call tools, got %d tools", len(tools))
	}

	round := TrackWireTools(ctx)
	ObserveWireTools(round, ojson.NewDoc(prepared), true, nil)
	search := marshal(map[string]any{"type": "message", "stop_reason": "tool_use", "content": []any{
		map[string]any{"type": "tool_use", "name": SearchToolName, "id": "s1", "input": map[string]any{"query": "operation number 137"}},
	}})
	found, err := local.Resolve(round, prepared, search, true)
	if err != nil || found.Continue == nil {
		t.Fatalf("search did not continue: %v", err)
	}
	text := ojson.GetBytes(found.Continue, "messages.2.content.0.content.0.text").String()
	if len(text) > searchResultMaxBytes {
		t.Fatalf("a search result of %d bytes is over its %d byte cap", len(text), searchResultMaxBytes)
	}
	var hits []struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if err := json.Unmarshal([]byte(text), &hits); err != nil || len(hits) == 0 || !strings.Contains(hits[0].Description, "operation number 137.") {
		t.Fatalf("search did not rank the named tool first: %v %q", err, text[:min(len(text), 200)])
	}

	invoke := marshal(map[string]any{"type": "message", "stop_reason": "tool_use", "content": []any{
		map[string]any{"type": "tool_use", "name": CallToolName, "id": "c1", "input": map[string]any{"name": hits[0].Name, "arguments": map[string]any{"q": "x"}}},
	}})
	done, err := local.Resolve(round, prepared, invoke, true)
	if err != nil || done.Continue == nil || ojson.GetBytes(done.Continue, "messages.2.content.0.content.0.text").String() != "done" {
		t.Fatalf("call did not reach the connector: %v", err)
	}
	if len(called) != 1 || called[0] != "op137" {
		t.Fatalf("the connector received %v, want op137", called)
	}

	refused := marshal(map[string]any{"type": "message", "stop_reason": "tool_use", "content": []any{
		map[string]any{"type": "tool_use", "name": CallToolName, "id": "c2", "input": map[string]any{"name": "not-granted", "arguments": map[string]any{}}},
	}})
	denied, err := local.Resolve(round, prepared, refused, true)
	if err != nil || !ojson.GetBytes(denied.Continue, "messages.2.content.0.is_error").Bool() {
		t.Fatalf("a tool outside the grant was not refused: %v", err)
	}
}
