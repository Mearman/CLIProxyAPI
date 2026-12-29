package claudeconnectors

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
	"gopkg.in/yaml.v3"
)

func TestAccountGrantsScopeClaudeMessagesAndMCP(t *testing.T) {
	ctx := context.Background()
	manager := coreauth.NewManager(nil, nil, nil)
	accounts := make(map[string]config.OAuthCapabilityAccount)
	for _, id := range []string{"a", "b", "denied"} {
		_, err := manager.Register(ctx, &coreauth.Auth{ID: id, Provider: "claude", Metadata: map[string]any{
			"access_token": "sk-ant-oat-" + id, "account_uuid": "subject-" + id, "organization_uuid": "org",
		}})
		if err != nil {
			t.Fatal(err)
		}
		accounts[id] = config.OAuthCapabilityAccount{Provider: "claude", CredentialID: id, Subject: "subject-" + id, Organization: "org"}
	}
	grants := []config.OAuthCapabilityGrant{
		{ClientKey: "first", Accounts: map[string][]string{"a": {"claude.artifacts.read"}, "b": {"claude.artifacts.edit"}}},
		{ClientKey: "second", Accounts: map[string][]string{"b": {"claude.artifacts.read"}}},
	}
	cfg := &config.SDKConfig{
		ClaudeOAuthConnectors:   config.ClaudeOAuthConnectorsConfig{ClientKey: "legacy", Artifacts: true},
		OAuthCapabilityAccounts: accounts, OAuthCapabilityGrants: &grants,
	}
	gateway := New(manager, func() *config.SDKConfig { return cfg })
	var calls atomic.Int32
	gateway.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		account := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer sk-ant-oat-")
		if account == "denied" || r.URL.String() != artifactsURL {
			t.Errorf("ungranted discovery or call for %q on %s", account, r.URL.Path)
		}
		status := http.StatusOK
		var body string
		switch r.Header.Get("Mcp-Method") {
		case "initialize":
			body = `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`
		case "notifications/initialized":
			status = http.StatusAccepted
		case "tools/list":
			body = `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"list_artifacts","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}},{"name":"edit_version","inputSchema":{"type":"object"}}]}}`
		case "tools/call":
			calls.Add(1)
			body = fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":%q}]}}`, account)
		default:
			t.Error("unexpected Artifact operation")
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})

	payload := []byte(`{"messages":[{"role":"user","content":"edit"}]}`)
	prepared, local := gateway.PrepareLocal(ctx, "first", payload)
	if local == nil || len(local.targets) != 2 {
		t.Fatal("first client should see two granted operations")
	}
	var edit target
	for _, entry := range gateway.tools(ctx, "first") {
		if !local.Owns(entry.Name) {
			t.Fatalf("granted operation %s was not injected", entry.upstreamName)
		}
		switch {
		case entry.alias == "a" && entry.upstreamName == "list_artifacts":
		case entry.alias == "b" && entry.upstreamName == "edit_version":
			edit = entry
		default:
			t.Fatalf("unexpected native tool %s for %s", entry.upstreamName, entry.alias)
		}
	}
	mcp := func(ctx context.Context, client, method string, params any) (int, []byte) {
		t.Helper()
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, ClientPath, strings.NewReader(string(marshal(map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": method, "params": params,
		}))))
		req.Header.Set("X-Claude-Code-Session-Id", "spoofed-session")
		w := httptest.NewRecorder()
		gateway.ServeClient(w, req, client)
		return w.Code, w.Body.Bytes()
	}
	code, result := mcp(ctx, "second", "tools/list", nil)
	tools := ojson.GetBytes(result, "result.tools").Array()
	if code != http.StatusOK || len(tools) != 1 || !strings.Contains(tools[0].Get("description").String(), "Account b.") ||
		!strings.HasSuffix(tools[0].Get("name").String(), "list_artifacts") {
		t.Fatalf("second client's catalog did not preserve its read-only grant: %s", result)
	}
	args := map[string]any{"slug": "same-slug", "base_version": "v1", "edits": []any{map[string]string{"old_text": "old", "new_text": "new"}}}
	params := map[string]any{"name": edit.Name, "arguments": args}
	if _, response := mcp(ctx, "second", "tools/call", params); !ojson.GetBytes(response, "error").Exists() || calls.Load() != 0 {
		t.Fatal("guessed tool name bypassed a grant")
	}
	if _, response := mcp(ctx, "first", "tools/call", params); ojson.GetBytes(response, "result.content.0.text").String() != "b" || calls.Load() != 1 {
		t.Fatal("edit was not routed to its granted account")
	}
	if code, _ := mcp(ctx, "legacy", "tools/list", nil); code != http.StatusForbidden {
		t.Fatal("legacy key bypassed the configured grants")
	}

	cfg.ConnectorCallGate = []string{"/bin/sh", "-c", "echo edit-denied >&2; exit 2"}
	native := coreusage.WithAccessProvider(coreusage.WithAPIKey(ctx, "first"), "config-inline")
	if _, response := mcp(ctx, "first", "tools/call", params); !strings.Contains(ojson.GetBytes(response, "error.message").String(), "trusted caller") || calls.Load() != 1 {
		t.Fatalf("write without trusted caller reached dispatch: %s", response)
	}
	if _, response := mcp(native, "first", "tools/call", params); !strings.Contains(ojson.GetBytes(response, "error.message").String(), "edit-denied") || calls.Load() != 1 {
		t.Fatalf("gate denial reached dispatch: %s", response)
	}
	read := map[string]any{"name": tools[0].Get("name").String(), "arguments": map[string]any{}}
	if _, response := mcp(ctx, "second", "tools/call", read); ojson.GetBytes(response, "result.content.0.text").String() != "b" || calls.Load() != 2 {
		t.Fatalf("read was refused by the write gate: %s", response)
	}
	cfg.ConnectorCallGate = []string{"/bin/sh", "-c", "exit 0"}
	if _, response := mcp(native, "first", "tools/call", params); ojson.GetBytes(response, "result.content.0.text").String() != "b" || calls.Load() != 3 {
		t.Fatalf("gate approval did not reach the granted account: %s", response)
	}

	callsBeforeRevocation := calls.Load()
	delete(grants[0].Accounts, "b")
	reply := marshal(map[string]any{"stop_reason": "tool_use", "content": []any{
		map[string]any{"type": "tool_use", "id": "tool1", "name": edit.Name, "input": args},
	}})
	tracked := TrackWireTools(ctx)
	ObserveWireTools(tracked, ojson.NewDoc(prepared), true, nil)
	turn, err := local.Resolve(tracked, prepared, reply, true)
	if err != nil || !ojson.GetBytes(turn.Continue, "messages.2.content.0.is_error").Bool() || calls.Load() != callsBeforeRevocation {
		t.Fatalf("revoked tool calls before = %d, after = %d, result = %s, error = %v", callsBeforeRevocation, calls.Load(), turn.Continue, err)
	}
}

func TestEmptyAccountGrantConfigDisablesLegacyKey(t *testing.T) {
	const legacy = "claude-oauth-connectors:\n  client-key: legacy\n"
	for _, tt := range []struct {
		name    string
		input   string
		allowed bool
	}{
		{name: "omitted", input: legacy, allowed: true},
		{name: "empty", input: legacy + "oauth-capability-grants: []\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var cfg config.Config
			if err := yaml.Unmarshal([]byte(tt.input), &cfg); err != nil {
				t.Fatal(err)
			}
			raw, err := yaml.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			var roundTrip config.Config
			if err := yaml.Unmarshal(raw, &roundTrip); err != nil {
				t.Fatal(err)
			}
			for _, loaded := range []*config.Config{&cfg, &roundTrip} {
				if got := capabilityPolicy(&loaded.SDKConfig, "legacy") != nil; got != tt.allowed {
					t.Fatalf("legacy key allowed = %v, want %v", got, tt.allowed)
				}
			}
		})
	}
}
