package claudeconnectors

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/mcpgateway"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/remotemcp"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestPrepareLocalDefersLargeRemoteToolsAndNamesTheirAccount(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_, _ = io.WriteString(w, `{"access_token":"a","expires_in":3600}`)
			return
		}
		mcpgateway.Serve(w, r, "fake", func(context.Context) []mcpgateway.Tool {
			return []mcpgateway.Tool{{Name: "big", Description: strings.Repeat("x", InjectedToolBudgetTokens*bytesPerToken), InputSchema: json.RawMessage(`{"type":"object"}`)}}
		}, nil)
	}))
	defer server.Close()
	manager := coreauth.NewManager(nil, nil, nil)
	if _, err := manager.Register(context.Background(), &coreauth.Auth{ID: "g", Provider: remotemcp.Provider, Metadata: map[string]any{
		"oauth": "google", "email": "e", "sub": "s", "refresh_token": "r",
	}}); err != nil {
		t.Fatal(err)
	}
	cfg := &config.SDKConfig{
		RemoteMCP: &config.RemoteMCPConfig{
			Servers: map[string]config.RemoteMCPServer{"fake": {URL: server.URL, OAuth: "google"}},
			OAuth:   map[string]config.RemoteMCPOAuth{"google": {TokenURL: server.URL + "/token"}},
		},
		OAuthCapabilityAccounts: map[string]config.OAuthCapabilityAccount{"personal": {Provider: remotemcp.Provider, CredentialID: "g", Subject: "e", Organization: "s"}},
		OAuthCapabilityGrants:   &[]config.OAuthCapabilityGrant{{ClientKey: "allowed", Accounts: map[string][]string{"personal": {"mcp.fake"}}}},
	}
	current := func() *config.SDKConfig { return cfg }
	gateway := New(manager, current)
	gateway.RemoteMCP = remotemcp.New(manager, current)
	prepare := func() ([]byte, *LocalTools) {
		return gateway.PrepareLocal(context.Background(), "allowed", []byte(`{"messages":[{"role":"user","content":"hi"}]}`))
	}
	prepared, local := prepare()
	// The server is listed in the background, so its tool appears on a later request.
	for deadline := time.Now().Add(10 * time.Second); (local == nil || !local.Owns("mcp__cliproxy__fake_big")) && time.Now().Before(deadline); prepared, local = prepare() {
		time.Sleep(10 * time.Millisecond)
	}
	doc := ojson.ParseBytes(prepared)
	if local == nil || !local.Owns("mcp__cliproxy__fake_big") || !doc.Get("tools.0.defer_loading").Bool() ||
		!strings.Contains(doc.Get("system").Raw, "listed once for these accounts: personal") {
		t.Fatalf("unexpected request: %.600s", doc.Get("system").Raw)
	}
}

func TestResourceBlockNeverPutsBase64IntoText(t *testing.T) {
	pdf := resourceBlock(ojson.Parse(`{"mimeType":"application/pdf","blob":"QUJD"}`))
	other := resourceBlock(ojson.Parse(`{"mimeType":"application/zip","blob":"QUJD","name":"a.docx"}`))
	if pdf["type"] != "document" || other["type"] != "text" || strings.Contains(other["text"].(string), "QUJD") {
		t.Fatalf("pdf = %v, other = %v", pdf, other)
	}
}
