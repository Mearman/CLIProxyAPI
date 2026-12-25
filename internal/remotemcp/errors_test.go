package remotemcp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestARefusedCheckReportsTheReasonAndNotTheBody(t *testing.T) {
	tools := strings.Repeat(`{"name":"a_tool","description":"words"},`, 500)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_, _ = w.Write([]byte(`{"access_token":"held","expires_in":3600}`))
			return
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="x", error="invalid_token"`)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[` + tools + `{}]},"error":{"message":"token held\nis refused"}}`))
	}))
	defer server.Close()
	cfg := &config.Config{}
	cfg.RemoteMCP = &config.RemoteMCPConfig{
		OAuth:   map[string]config.RemoteMCPOAuth{"test": {TokenURL: server.URL + "/token"}},
		Servers: map[string]config.RemoteMCPServer{"notes": {URL: server.URL + "/mcp", OAuth: "test", Scopes: []string{"read"}}},
	}
	auth := &coreauth.Auth{ID: "a", Provider: Provider, Metadata: map[string]any{"oauth": "test", "refresh_token": "r", "scopes": []string{"read"}}}
	var got string
	for _, result := range CheckServers(context.Background(), cfg, auth) {
		if result.Server == "notes" {
			got = result.Result
		}
	}
	want := "FAILED: calls are refused for this account: MCP initialize: HTTP 401 invalid_token: token [redacted] is refused"
	if got != want {
		t.Fatalf("result = %.400q (%d bytes)", got, len(got))
	}
}
