package claudeconnectors

import (
	"strings"
	"testing"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// Claude Code keeps its own ToolSearch, which lists only the tools the client knows, so a model told nothing about the
// deferred connector tools never reaches them (it fell back to WebFetch and a browser). The note names the tool that does.
func TestDeferredConnectorToolsAreAnnouncedToTheModel(t *testing.T) {
	gateway, _ := newDeferredGateway(t, 400)
	ctx := t.Context()
	cases := []struct {
		name    string
		payload string
		blocks  []string
	}{
		{"no system prompt", `{"messages":[{"role":"user","content":"hi"}]}`, nil},
		{"system prompt as text", `{"system":"be brief","messages":[{"role":"user","content":"hi"}]}`, []string{"be brief"}},
		{"system prompt as blocks", `{"system":[{"type":"text","text":"be brief","cache_control":{"type":"ephemeral"}}],"messages":[{"role":"user","content":"hi"}]}`, []string{"be brief"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prepared, local := gateway.PrepareLocal(ctx, "allowed", []byte(tc.payload))
			if local == nil {
				t.Fatal("a granted key lost its connectors")
			}
			system := ojson.GetBytes(prepared, "system")
			if !system.IsArray() {
				t.Fatalf("system is not a list of blocks: %s", system.Raw)
			}
			blocks := system.Array()
			if len(blocks) != len(tc.blocks)+1 {
				t.Fatalf("want the original blocks plus one note, got %d blocks: %s", len(blocks), system.Raw)
			}
			for i, want := range tc.blocks {
				if blocks[i].Get("text").String() != want {
					t.Fatalf("block %d was changed: %s", i, blocks[i].Raw)
				}
			}
			note := blocks[len(blocks)-1]
			if note.Get("cache_control").Exists() {
				t.Fatalf("the note must sit after the cached prefix, not inside it: %s", note.Raw)
			}
			text := note.Get("text").String()
			// A key may be granted Artifact writes, so the note must not tell the model the tools only read.
			if strings.Contains(text, "read-only") {
				t.Fatalf("the note must not call the Artifact tools read-only: %q", text)
			}
			// A model whose history holds the built-in Artifact tool's refusal gives up unless told these still work.
			if !strings.Contains(text, "built-in Artifact tool") {
				t.Fatalf("the note must say what to do when the built-in Artifact tool is refused: %q", text)
			}
			if !strings.Contains(text, ToolSearchName) || !strings.Contains(text, "ToolSearch") {
				t.Fatalf("the note must name the search tool to use and the one not to: %q", text)
			}
			// Each request is prepared once, but a continuation is built from a prepared request.
			again, _ := gateway.PrepareLocal(ctx, "allowed", prepared)
			if got := len(ojson.GetBytes(again, "system").Array()); got != len(blocks) {
				t.Fatalf("preparing a prepared request added another note: %d blocks", got)
			}
		})
	}
}

func TestNoteNamesTheSearchToolTheClientAlreadyHas(t *testing.T) {
	gateway, _ := newDeferredGateway(t, 400)
	payload := `{"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"tool_search_tool_regex_20251119","name":"tool_search_tool_regex"}]}`
	prepared, local := gateway.PrepareLocal(t.Context(), "allowed", []byte(payload))
	if local == nil {
		t.Fatal("a granted key lost its connectors")
	}
	text := ojson.GetBytes(prepared, "system.0.text").String()
	if !strings.Contains(text, "tool_search_tool_regex") || strings.Contains(text, ToolSearchName) {
		t.Fatalf("the note must name the client's own search tool: %q", text)
	}
}

func TestSmallCatalogueIsLoadedWithoutANote(t *testing.T) {
	gateway, _ := newDeferredGateway(t, 3)
	prepared, local := gateway.PrepareLocal(t.Context(), "allowed", []byte(`{"system":"be brief","messages":[{"role":"user","content":"hi"}]}`))
	if local == nil {
		t.Fatal("a granted key lost its connectors")
	}
	if got := ojson.GetBytes(prepared, "system"); got.Raw != `"be brief"` {
		t.Fatalf("tools that are loaded in full need no note, but system became %s", got.Raw)
	}
}

// Every granted account lists the same tools, told apart only by the account name in their descriptions. A search returns a handful of them, so a model that is not told the names concludes that the accounts missing from that handful do not exist.
func TestNoteNamesTheGrantedAccounts(t *testing.T) {
	manager := coreauth.NewManager(nil, nil, nil)
	accounts := map[string]config.OAuthCapabilityAccount{}
	for _, id := range []string{"work", "work-team", "private"} {
		if _, err := manager.Register(t.Context(), &coreauth.Auth{ID: id, Provider: "claude", Metadata: map[string]any{
			"access_token": "sk-ant-oat-" + id, "account_uuid": "subject-" + id, "organization_uuid": "org",
		}}); err != nil {
			t.Fatal(err)
		}
		accounts[id] = config.OAuthCapabilityAccount{Provider: "claude", CredentialID: id, Subject: "subject-" + id, Organization: "org"}
	}
	grants := []config.OAuthCapabilityGrant{
		{ClientKey: "allowed", Accounts: map[string][]string{"work": {"claude.connectors"}, "work-team": {"claude.connectors"}}},
		{ClientKey: "other", Accounts: map[string][]string{"private": {"claude.connectors"}}},
	}
	cfg := &config.SDKConfig{OAuthCapabilityAccounts: accounts, OAuthCapabilityGrants: &grants}
	gateway := New(manager, func() *config.SDKConfig { return cfg })
	var called []string
	gateway.client.Transport = deferredUpstream(t, 400, &called)

	prepared, local := gateway.PrepareLocal(t.Context(), "allowed", []byte(`{"messages":[{"role":"user","content":"hi"}]}`))
	if local == nil {
		t.Fatal("a granted key lost its connectors")
	}
	text := ojson.GetBytes(prepared, "system.0.text").String()
	if !strings.Contains(text, "work, work-team") {
		t.Fatalf("the note must name each granted account: %q", text)
	}
	if strings.Contains(text, "private") {
		t.Fatalf("the note must not name an account this key was not granted: %q", text)
	}
}
