package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	proxyconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

// CONNECT is answered by the interception proxy only when a CA directory is configured.
func TestServerServesConnectOnlyWithAClaudeInterceptCA(t *testing.T) {
	connect := func(cfg *proxyconfig.Config) int {
		server := newTestServerWithConfig(t, cfg)
		req := httptest.NewRequest(http.MethodConnect, "http://api.anthropic.com:443", nil)
		req.RemoteAddr = "127.0.0.1:5000"
		w := httptest.NewRecorder()
		server.Handler().ServeHTTP(w, req)
		return w.Code
	}
	if code := connect(&proxyconfig.Config{}); code == http.StatusProxyAuthRequired {
		t.Fatal("interception answered without being configured")
	}
	cfg := &proxyconfig.Config{}
	cfg.ClaudeIntercept.CADir = t.TempDir()
	if code := connect(cfg); code != http.StatusProxyAuthRequired {
		t.Fatalf("a CONNECT without a proxy credential was answered %d", code)
	}
}
