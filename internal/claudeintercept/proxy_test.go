package claudeintercept

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/claudeconnectors"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

type upstreamFunc func(*http.Request) (*http.Response, error)

func (f upstreamFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// The client holds a placeholder token. What it may reach, and with whose credential, is decided by the grants of
// the client key in its proxy password.
func TestInterceptedSessionReachesOnlyWhatTheKeyIsGranted(t *testing.T) {
	manager := coreauth.NewManager(nil, nil, nil)
	if _, err := manager.Register(context.Background(), &coreauth.Auth{ID: "one", Provider: "claude", Metadata: map[string]any{
		"access_token": "sk-ant-oat-pooled", "account_uuid": "subject", "organization_uuid": "org",
	}}); err != nil {
		t.Fatal(err)
	}
	grants := []config.OAuthCapabilityGrant{{ClientKey: "key", Accounts: map[string][]string{"reader": {"claude.artifacts.read"}}}}
	cfg := &config.SDKConfig{
		OAuthCapabilityAccounts: map[string]config.OAuthCapabilityAccount{"reader": {Provider: "claude", CredentialID: "one", Subject: "subject", Organization: "org"}},
		OAuthCapabilityGrants:   &grants,
	}
	gateway := claudeconnectors.New(manager, func() *config.SDKConfig { return cfg })
	dir := t.TempDir()
	var modelAuth string
	proxy, err := New(dir, gateway, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		modelAuth = r.Header.Get("Authorization")
		_, _ = io.WriteString(w, "model")
	}))
	if err != nil {
		t.Fatal(err)
	}
	var forwarded []string
	proxy.upstream = upstreamFunc(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Authorization") != "Bearer sk-ant-oat-pooled" || r.URL.Host != interceptHost || r.Header.Get("Proxy-Authorization") != "" {
			t.Errorf("forwarded request carried the wrong credential or host")
		}
		forwarded = append(forwarded, r.Method+" "+r.URL.Path)
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("account"))}, nil
	})
	server := httptest.NewServer(proxy)
	defer server.Close()

	info, err := os.Stat(filepath.Join(dir, caKeyFile))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the CA key must be readable by its owner only: %v", err)
	}
	pemBytes, err := os.ReadFile(filepath.Join(dir, CAFile))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pemBytes)
	client := func(user, password string) *http.Client {
		address, _ := url.Parse(server.URL)
		address.User = url.UserPassword(user, password)
		return &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(address), TLSClientConfig: &tls.Config{RootCAs: roots}}}
	}
	send := func(method, path, body string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(method, "https://"+interceptHost+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer placeholder")
		resp, errDo := client("reader", "key").Do(req)
		if errDo != nil {
			t.Fatal(errDo)
		}
		defer func() { _ = resp.Body.Close() }()
		data, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(data)
	}

	if code, body := send(http.MethodPost, "/v1/messages", `{}`); code != 200 || body != "model" || modelAuth != "Bearer key" {
		t.Fatalf("a model request must go to the server with the client key: %d %q", code, body)
	}
	for _, allowed := range [][3]string{
		{http.MethodGet, "/api/claude_code/policy_limits", ""},
		{http.MethodGet, "/api/frame/artifacts", ""},
		{http.MethodPost, "/api/artifacts/mcp", `{"method":"tools/list"}`},
		{http.MethodPost, "/api/artifacts/mcp", `{"method":"tools/call","params":{"name":"get_artifact"}}`},
	} {
		if code, _ := send(allowed[0], allowed[1], allowed[2]); code != 200 {
			t.Errorf("a granted request was refused: %v %d", allowed, code)
		}
	}
	before := len(forwarded)
	for _, refused := range [][3]string{
		{http.MethodPost, "/api/artifacts/mcp", `{"method":"tools/call","params":{"name":"publish_version"}}`},
		{http.MethodPost, "/api/artifacts/mcp", `[{"method":"tools/call","params":{"name":"publish_version"}}]`},
		{http.MethodPost, "/api/frame/artifacts", "{}"},
		{http.MethodGet, "/api/oauth/profile", ""},
		{http.MethodPut, "/api/artifacts/mcp/upload/x", "data"},
	} {
		if code, _ := send(refused[0], refused[1], refused[2]); code != 404 {
			t.Errorf("an ungranted request was answered: %v %d", refused, code)
		}
	}
	if len(forwarded) != before {
		t.Fatalf("an ungranted request reached the account: %v", forwarded[before:])
	}
	for _, bad := range [][2]string{{"reader", "wrong"}, {"other", "key"}} {
		if resp, errDo := client(bad[0], bad[1]).Get("https://" + interceptHost + "/api/frame/artifacts"); errDo == nil {
			_ = resp.Body.Close()
			t.Errorf("a bad proxy credential opened a tunnel: %v", bad)
		}
	}
}
