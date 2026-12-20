package claudeconnectors

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestLocalArtifactsKeepReadsAndEditsOnTheSelectedAccount(t *testing.T) {
	ctx := context.Background()
	manager := coreauth.NewManager(nil, nil, nil)
	for _, id := range []string{"reader", "writer", "unavailable"} {
		_, err := manager.Register(ctx, &coreauth.Auth{ID: id, Provider: "claude", Metadata: map[string]any{"access_token": "sk-ant-oat-" + id}})
		if err != nil {
			t.Fatal(err)
		}
	}
	cfg := &config.SDKConfig{ClaudeOAuthConnectors: config.ClaudeOAuthConnectorsConfig{
		ClientKey: "allowed", Artifacts: true,
	}}
	gateway := New(manager, func() *config.SDKConfig { return cfg })
	var mu sync.Mutex
	var edits []string
	gateway.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		reply := func(status int, payload string) *http.Response {
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(payload)), Header: make(http.Header)}
		}
		if r.Method == http.MethodGet && r.URL.String() == catalogURL {
			return reply(http.StatusOK, `{"data":[]}`), nil
		}
		if r.URL.String() != artifactsURL || r.Header.Get("Anthropic-Beta") != "oauth-2025-04-20" {
			t.Errorf("unexpected Artifact request path or headers: %s", r.URL.Path)
		}
		account := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer sk-ant-oat-")
		if account == "unavailable" {
			return reply(http.StatusNotFound, ""), nil
		}
		var call struct {
			Method string `json:"method"`
			Params struct {
				Name string `json:"name"`
				Args struct {
					Slug    string `json:"slug"`
					Version string `json:"base_version"`
				} `json:"arguments"`
			} `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&call); err != nil {
			return nil, err
		}
		if r.Header.Get("Mcp-Method") != call.Method {
			t.Error("Artifact request omitted the MCP method")
		}
		switch call.Method {
		case "initialize":
			return reply(http.StatusOK, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`), nil
		case "notifications/initialized":
			return reply(http.StatusAccepted, ""), nil
		case "tools/list":
			return reply(http.StatusOK, `{"jsonrpc":"2.0","id":1,"result":{"tools":[
				{"name":"list_artifacts","inputSchema":{"type":"object"}},
				{"name":"get_artifact","inputSchema":{"type":"object"}},
				{"name":"edit_version","inputSchema":{"type":"object"}},
				{"name":"delete_artifact","inputSchema":{"type":"object"}},
				{"name":"publish_version","inputSchema":{"type":"object"}}
			]}}`), nil
		case "tools/call":
			if r.Header.Get("Mcp-Name") != call.Params.Name {
				t.Error("Artifact call omitted the MCP tool name")
			}
			switch call.Params.Name {
			case "list_artifacts":
				return reply(http.StatusOK, `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"same-slug on `+account+`"}]}}`), nil
			case "get_artifact":
				if call.Params.Args.Slug != "same-slug" {
					t.Errorf("unexpected read slug: %s", call.Params.Args.Slug)
				}
				return reply(http.StatusOK, `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"owned by `+account+`"}]}}`), nil
			case "edit_version":
				if call.Params.Args.Slug != "same-slug" || call.Params.Args.Version != "version1" {
					t.Error("edit lost its target or base version")
				}
				mu.Lock()
				edits = append(edits, account)
				mu.Unlock()
				if account == "reader" {
					return reply(http.StatusForbidden, ""), nil
				}
				return reply(http.StatusOK, `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"saved on writer"}]}}`), nil
			}
		}
		t.Errorf("unexpected Artifact operation: %s %s", call.Method, call.Params.Name)
		return reply(http.StatusBadRequest, ""), nil
	})

	payload := []byte(`{"messages":[{"role":"user","content":"Edit the existing artifact"}]}`)
	prepared, local := gateway.PrepareLocal(ctx, "allowed", payload)
	if local == nil || len(local.targets) != 6 {
		t.Fatalf("expected three allowed tools per available account, got %s", ojson.GetBytes(prepared, "tools").Raw)
	}
	advertised := gateway.tools(ctx, "allowed")
	call := func(account, operation string, args map[string]any) ojson.Result {
		t.Helper()
		var name string
		for _, entry := range advertised {
			if entry.authID == account && entry.upstreamName == operation && local.Owns(entry.Name) {
				name = entry.Name
			}
		}
		if name == "" {
			t.Fatalf("missing operation %s for %s", operation, account)
		}
		tracked := TrackWireTools(ctx)
		ObserveWireTools(tracked, ojson.NewDoc(prepared), true, nil)
		response := marshal(map[string]any{"type": "message", "stop_reason": "tool_use", "content": []any{
			map[string]any{"type": "tool_use", "id": "tool-1", "name": name, "input": args},
		}})
		turn, err := local.Resolve(tracked, prepared, response, true)
		if err != nil || turn.Continue == nil {
			t.Fatalf("could not continue after Artifact call: %v", err)
		}
		return ojson.GetBytes(turn.Continue, "messages.2.content.0")
	}
	for _, account := range []string{"reader", "writer"} {
		if got := call(account, "list_artifacts", nil).Get("content.0.text").String(); got != "same-slug on "+account {
			t.Errorf("list used the wrong account: %s", got)
		}
		if got := call(account, "get_artifact", map[string]any{"slug": "same-slug"}).Get("content.0.text").String(); got != "owned by "+account {
			t.Errorf("read used the wrong account: %s", got)
		}
	}
	arguments := map[string]any{"slug": "same-slug", "base_version": "version1", "edits": []any{map[string]string{"old_text": "old", "new_text": "new"}}}
	if got := call("reader", "edit_version", arguments); !got.Get("is_error").Bool() || len(edits) != 1 || edits[0] != "reader" {
		t.Fatal("denied edit was not stopped on its selected account")
	}
	if got := call("writer", "edit_version", arguments).Get("content.0.text").String(); got != "saved on writer" {
		t.Errorf("edit did not use the writing account: %s", got)
	}
	if got := call("writer", "edit_version", map[string]any{"slug": "same-slug"}); !got.Get("is_error").Bool() || len(edits) != 2 {
		t.Fatal("incomplete edit reached the Artifact service")
	}
	writer, ok := manager.GetByID("writer")
	if !ok {
		t.Fatal("missing registered writer")
	}
	writer.Metadata["access_token"] = "sk-ant-oat-replacement"
	if _, err := manager.Update(ctx, writer); err != nil {
		t.Fatal(err)
	}
	if got := call("writer", "edit_version", arguments); !got.Get("is_error").Bool() || len(edits) != 2 {
		t.Fatal("a tool discovered under the old login edited through its replacement")
	}
	cfg.ClaudeOAuthConnectors.Artifacts = false
	if got := call("writer", "edit_version", arguments); !got.Get("is_error").Bool() || len(edits) != 2 {
		t.Fatal("previously discovered edit remained callable after revocation")
	}
	if _, tools := gateway.PrepareLocal(ctx, "allowed", payload); tools != nil {
		t.Fatal("disabled Artifact tools remained in the cached catalog")
	}
}
