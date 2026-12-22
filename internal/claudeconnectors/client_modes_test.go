package claudeconnectors

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestOnlyAnExplicitOffDeclinesInjectedTools(t *testing.T) {
	for value, want := range map[string]bool{"": false, "on": false, "off": true} {
		header := make(http.Header)
		header.Set("x-cliproxy-connector-tools", value)
		if got := DeclinesInjectedTools(header); got != want {
			t.Errorf("%q declined=%v, want %v", value, got, want)
		}
	}
}

// A call made for an intercepted client is checked like an injected one: the grant decides the tool, and the
// gateway's argument rules still apply.
func TestInterceptedArtifactCallsKeepTheGatewaysChecks(t *testing.T) {
	manager := coreauth.NewManager(nil, nil, nil)
	if _, err := manager.Register(t.Context(), &coreauth.Auth{ID: "one", Provider: "claude", Metadata: map[string]any{
		"access_token": "sk-ant-oat-pooled", "account_uuid": "subject", "organization_uuid": "org",
	}}); err != nil {
		t.Fatal(err)
	}
	grants := []config.OAuthCapabilityGrant{{ClientKey: "key", Accounts: map[string][]string{"writer": {"claude.artifacts.read", artifactCreateContentCapability}}}}
	cfg := &config.SDKConfig{
		OAuthCapabilityAccounts: map[string]config.OAuthCapabilityAccount{"writer": {Provider: "claude", CredentialID: "one", Subject: "subject", Organization: "org"}},
		OAuthCapabilityGrants:   &grants,
	}
	gateway := New(manager, func() *config.SDKConfig { return cfg })
	var called []string
	gateway.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		body := `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"get_artifact","inputSchema":{"type":"object"}},{"name":"publish_version","inputSchema":{"type":"object"}},{"name":"delete_asset","inputSchema":{"type":"object"}}]}}`
		if r.Header.Get("Mcp-Method") == "tools/call" {
			called = append(called, r.Header.Get("Mcp-Name"))
			body = `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"done"}]}}`
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})
	text := func(value string) json.RawMessage { raw, _ := json.Marshal(value); return raw }
	if _, granted, err := gateway.CallArtifactTool(t.Context(), "key", "writer", "get_artifact", map[string]json.RawMessage{"slug": text("s")}); !granted || err != nil {
		t.Fatalf("a granted read was refused: %v %v", granted, err)
	}
	if _, granted, _ := gateway.CallArtifactTool(t.Context(), "key", "writer", "delete_asset", map[string]json.RawMessage{"slug": text("s")}); granted {
		t.Fatal("an ungranted delete was run")
	}
	if _, _, err := gateway.CallArtifactTool(t.Context(), "key", "writer", "publish_version", map[string]json.RawMessage{"content": text("<p>"), "slug": text("someone-else")}); err == nil {
		t.Fatal("publish_version took an argument outside the create-content grant")
	}
	if len(called) != 1 || called[0] != "get_artifact" {
		t.Fatalf("only the granted, well-formed call may reach the server: %v", called)
	}
}
