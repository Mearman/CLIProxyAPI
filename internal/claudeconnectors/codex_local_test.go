package claudeconnectors

import (
	"strings"
	"testing"

	"github.com/MoeForge/moego/ojson"
	codexaccount "github.com/router-for-me/CLIProxyAPI/v8/internal/client/codex/account"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestNativeToolsDiscoverCodexAccountAndRecheckGrant(t *testing.T) {
	ctx := t.Context()
	manager := coreauth.NewManager(nil, nil, nil)
	_, err := manager.Register(ctx, &coreauth.Auth{ID: "codex-b", Provider: "codex",
		Metadata: map[string]any{"access_token": "probe", "email": "b@example.test", "account_id": "workspace"}})
	if err != nil {
		t.Fatal(err)
	}
	grants := []config.OAuthCapabilityGrant{{ClientKey: "reader", Accounts: map[string][]string{"b": {"codex.account.usage"}}}}
	cfg := &config.SDKConfig{
		CodexAccountAppServer: "/not-used-after-revocation/codex",
		OAuthCapabilityGrants: &grants,
		OAuthCapabilityAccounts: map[string]config.OAuthCapabilityAccount{
			"b": {Provider: "codex", CredentialID: "codex-b", Subject: "b@example.test", Organization: "workspace"},
		},
	}
	g := New(manager, func() *config.SDKConfig { return cfg })
	g.CodexAccounts = codexaccount.New(manager, func() *config.SDKConfig { return cfg })
	payload := []byte(`{"model":"claude-sonnet-4-6","messages":[{"role":"user","content":"Read account usage."}]}`)
	if _, local := g.PrepareLocal(ctx, "unknown", payload); local != nil {
		t.Fatal("ungranted client received native Codex tools")
	}
	prepared, local := g.PrepareLocal(ctx, "reader", payload)
	items := ojson.GetBytes(prepared, "tools").Array()
	if local == nil || len(items) != 1 {
		t.Fatal("Codex-only grant did not produce a native tool")
	}
	name := items[0].Get("name").String()
	if !strings.HasSuffix(name, "_account_usage") || !local.Owns(name) || ojson.GetBytes(prepared, "mcp_servers").Exists() {
		t.Fatal("Codex account tool was not bound locally")
	}
	colliding := ojson.NewDoc(payload)
	if err := colliding.Set("tools", []map[string]any{{"name": name, "input_schema": map[string]string{"type": "object"}}}); err != nil {
		t.Fatal(err)
	}
	if _, local := g.PrepareLocal(ctx, "reader", colliding.Bytes()); local != nil {
		t.Fatal("proxy claimed a client-owned tool with the same name")
	}
	round := TrackWireTools(ctx)
	ObserveWireTools(round, ojson.NewDoc(prepared), true, nil)
	delete(grants[0].Accounts, "b")
	reply := marshal(map[string]any{"stop_reason": "tool_use", "content": []map[string]any{
		{"type": "tool_use", "id": "call", "name": name, "input": map[string]any{}},
	}})
	turn, err := local.Resolve(round, prepared, reply, true)
	if err != nil {
		t.Fatal(err)
	}
	got := ojson.GetBytes(turn.Continue, "messages.2.content.0")
	if !got.Get("is_error").Bool() || got.Get("content").String() != "MCP tool is unavailable" {
		t.Fatal("revoked Codex tool reached the provider instead of being denied before execution")
	}
}
