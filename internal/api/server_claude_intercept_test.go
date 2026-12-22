package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	configaccess "github.com/router-for-me/CLIProxyAPI/v8/internal/access/config_access"
	proxyconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	sdkaccess "github.com/router-for-me/CLIProxyAPI/v8/sdk/access"
	sdkconfig "github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
)

// CONNECT is answered by the interception proxy only when a CA directory is configured.
func TestServerServesConnectOnlyWithAClaudeInterceptCA(t *testing.T) {
	connect := func(cfg *proxyconfig.Config, target string) int {
		server := newTestServerWithConfig(t, cfg)
		req := httptest.NewRequest(http.MethodConnect, target, nil)
		req.RemoteAddr = "127.0.0.1:5000"
		w := httptest.NewRecorder()
		server.Handler().ServeHTTP(w, req)
		return w.Code
	}
	// A proxy client sends the authority alone.
	const authority = "api.anthropic.com:443"
	if code := connect(&proxyconfig.Config{}, authority); code == http.StatusProxyAuthRequired {
		t.Fatal("interception answered without being configured")
	}
	cfg := &proxyconfig.Config{}
	cfg.ClaudeIntercept.CADir = t.TempDir()
	if code := connect(cfg, authority); code != http.StatusProxyAuthRequired {
		t.Fatalf("a CONNECT without a proxy credential was answered %d", code)
	}
	if code := connect(cfg, "/v1/tunnel"); code == http.StatusProxyAuthRequired {
		t.Fatal("a CONNECT to one of the server's own routes was taken by interception")
	}
}

// The proxy password is accepted by the same access check the API routes use, so a configured key passes and any
// other is refused.
func TestClaudeInterceptAcceptsOnlyAConfiguredClientKey(t *testing.T) {
	cfg := &proxyconfig.Config{SDKConfig: sdkconfig.SDKConfig{APIKeys: []string{"test-key"}}}
	server := newTestServerWithConfig(t, cfg)
	configaccess.Register(&cfg.SDKConfig)
	server.accessManager.SetProviders(sdkaccess.RegisteredProviders())
	if !server.acceptsNativeKey(context.Background(), "test-key") {
		t.Fatal("a configured client key was refused")
	}
	if server.acceptsNativeKey(context.Background(), "other-key") {
		t.Fatal("an unknown key was accepted")
	}
}
