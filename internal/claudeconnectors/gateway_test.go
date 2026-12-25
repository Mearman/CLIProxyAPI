package claudeconnectors

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestGatewayDiscoversAccountsAndCallsWithOwningCredential(t *testing.T) {
	ctx := context.Background()
	manager := coreauth.NewManager(nil, nil, nil)
	for _, id := range []string{"one", "two"} {
		_, err := manager.Register(ctx, &coreauth.Auth{ID: id, Provider: "claude", Metadata: map[string]any{"access_token": "sk-ant-oat-" + id}})
		if err != nil {
			t.Fatal(err)
		}
	}
	cfg := &config.SDKConfig{ClaudeOAuthConnectors: config.ClaudeOAuthConnectorsConfig{
		ClientKey: "allowed",
	}}
	gateway := New(manager, func() *config.SDKConfig { return cfg })
	gateway.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer sk-ant-oat-")
		if token != "one" && token != "two" {
			t.Errorf("unexpected upstream account")
		}
		code := http.StatusOK
		body := ""
		switch r.URL.Host {
		case "api.anthropic.com":
			body = `{"data":[{"id":"docs","display_name":"Docs","eligible":true,"default_max_permission":"allow","tools":[{"name":"restricted","effective_max_permission":"ask"}]}]}`
		case "mcp-proxy.anthropic.com":
			if r.Header.Get("X-Mcp-Client-Session-Id") == "" || r.URL.Path != "/v1/mcp/docs" {
				t.Errorf("invalid connector request")
			}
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
				body = `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"search","inputSchema":{"type":"object"}},{"name":"restricted","inputSchema":{"type":"object"}}]}}`
			case "tools/call":
				if msg.Params.Name != "search" {
					t.Errorf("wrong upstream tool: %s", msg.Params.Name)
				}
				body = `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"` + token + `"}]}}`
			default:
				t.Errorf("unexpected upstream MCP method %s", msg.Method)
			}
		default:
			t.Errorf("unexpected upstream host: %s", r.URL.Host)
		}
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})
	payload := []byte(`{"messages":[{"role":"user","content":"Search both accounts"}],"tools":[{"name":"local","input_schema":{"type":"object"}}]}`)
	plain, denied := gateway.PrepareLocal(ctx, "different", payload)
	if denied != nil || string(plain) != string(payload) {
		t.Fatal("injected tools for an unauthorized client")
	}
	prepared, local := gateway.PrepareLocal(ctx, "allowed", payload)
	tools := ojson.GetBytes(prepared, "tools").Array()
	if local == nil || len(tools) != 3 || tools[0].Get("name").String() != "local" ||
		ojson.GetBytes(prepared, "mcp_servers").Exists() {
		t.Fatal("expected the client's tool and two local connector tools")
	}
	round := TrackWireTools(ctx)
	wire := ojson.NewDoc(prepared)
	originalNames := map[string]string{
		"mcp__virtual__first":  tools[1].Get("name").String(),
		"mcp__virtual__second": tools[2].Get("name").String(),
	}
	if err := wire.Set("tools.1.name", "mcp__virtual__first"); err != nil {
		t.Fatal(err)
	}
	if err := wire.Set("tools.2.name", "mcp__virtual__second"); err != nil {
		t.Fatal(err)
	}
	ObserveWireTools(round, wire, true, originalNames)
	calls := []any{
		map[string]any{"type": "tool_use", "name": tools[1].Get("name").String(), "id": "c1", "input": map[string]any{}},
		map[string]any{"type": "tool_use", "name": tools[2].Get("name").String(), "id": "c2", "input": map[string]any{}},
	}
	response := marshal(map[string]any{"type": "message", "stop_reason": "tool_use", "content": calls})
	result, err := local.Resolve(round, prepared, response, true)
	if err != nil || result.Continue == nil {
		t.Fatalf("local continuation failed: %v", err)
	}
	seen := make(map[string]bool)
	for _, entry := range ojson.GetBytes(result.Continue, "messages.2.content").Array() {
		seen[entry.Get("content.0.text").String()] = true
	}
	if !seen["one"] || !seen["two"] {
		t.Fatal("calls did not reach the two distinct owning accounts")
	}

	// A request has its own LocalTools, so the mixed turn must not inherit the rounds of the one above.
	_, local = gateway.PrepareLocal(ctx, "allowed", payload)
	response = marshal(map[string]any{"type": "message", "stop_reason": "tool_use", "content": append(calls[:1], map[string]any{
		"type": "tool_use", "name": "local", "id": "external", "input": map[string]any{},
	})})
	result, err = local.Resolve(round, prepared, response, true)
	if err != nil || result.Continue != nil || ojson.GetBytes(result.Response, "content.0.id").String() != "external" {
		t.Fatalf("mixed turn did not expose only the client's tool: %v", err)
	}
	next := []byte(`{"messages":[{"role":"user","content":"Search both accounts"},{"role":"assistant","content":[{"type":"tool_use","id":"external","name":"local","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"external","content":"client result"}]}]}`)
	hydrated, _ := gateway.PrepareLocal(ctx, "allowed", next)
	if ojson.GetBytes(hydrated, "messages.1.content.0.id").String() != "c1" ||
		ojson.GetBytes(hydrated, "messages.2.content.0.tool_use_id").String() != "c1" ||
		ojson.GetBytes(hydrated, "messages.2.content.1.tool_use_id").String() != "external" {
		t.Fatal("mixed continuation did not restore both results")
	}

	withoutWireTools := TrackWireTools(ctx)
	if err := wire.Delete("tools.1"); err != nil {
		t.Fatal(err)
	}
	ObserveWireTools(withoutWireTools, wire, true, originalNames)
	withheld, err := local.Resolve(withoutWireTools, prepared, marshal(map[string]any{
		"type": "message", "stop_reason": "tool_use", "content": calls[:1],
	}), true)
	if err != nil || !ojson.GetBytes(withheld.Continue, "messages.2.content.0.is_error").Bool() {
		t.Fatal("expected an error result for a tool filtered from the upstream payload")
	}

	req := httptest.NewRequest(http.MethodPost, ClientPath, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	w := httptest.NewRecorder()
	gateway.ServeClient(w, req, "allowed")
	if w.Code != http.StatusOK || len(ojson.GetBytes(w.Body.Bytes(), "result.tools").Array()) != 2 {
		t.Fatal("the optional MCP endpoint did not serve the same catalog")
	}
}
