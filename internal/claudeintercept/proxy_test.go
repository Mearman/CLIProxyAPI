package claudeintercept

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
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
	calls := &recordingGateway{Gateway: gateway}
	revoked := false
	proxy, err := New(dir, calls, func(_ context.Context, key string) bool { return key == "key" && !revoked }, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		modelAuth = r.Header.Get("Authorization")
		_, _ = io.WriteString(w, "model")
	}))
	if err != nil {
		t.Fatal(err)
	}
	var forwarded []string
	var sent []string
	proxy.upstream = upstreamFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/api/artifacts/mcp" {
			body, _ := io.ReadAll(r.Body)
			sent = append(sent, r.Header.Get("Mcp-Method")+"|"+r.Header.Get("Mcp-Name")+"|"+string(body))
		}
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
	} {
		if code, _ := send(allowed[0], allowed[1], allowed[2]); code != 200 {
			t.Errorf("a granted request was refused: %v %d", allowed, code)
		}
	}
	// Only what was checked goes upstream: the message is rebuilt, so a repeated key cannot name one method to the
	// grant check and another to the server, and the routing headers come from the message.
	sent = nil
	req, _ := http.NewRequest(http.MethodPost, "https://"+interceptHost+"/api/artifacts/mcp", strings.NewReader(`{"id":1,"method":"tools/call","method":"tools/list","params":{}}`))
	req.Header.Set("Mcp-Method", "tools/call")
	req.Header.Set("Mcp-Name", "publish_version")
	if resp, errDo := client("reader", "key").Do(req); errDo != nil {
		t.Fatal(errDo)
	} else {
		_ = resp.Body.Close()
	}
	if len(sent) != 1 || !strings.HasPrefix(sent[0], "tools/list||") || strings.Contains(sent[0], "tools/call") {
		t.Fatalf("the client's own bytes or headers reached the Artifacts server: %v", sent)
	}
	// Tool calls never go upstream from here: the gateway runs them, with its own argument checks.
	sent = nil
	code, body := send(http.MethodPost, "/api/artifacts/mcp", `{"id":7,"method":"tools/call","params":{"name":"delete_asset","name":"get_artifact","arguments":{"slug":"x"}}}`)
	if code != 200 || len(sent) != 0 || len(calls.names) != 1 || calls.names[0] != "reader get_artifact" || !strings.Contains(body, `"id":7`) || !strings.Contains(body, "called") {
		t.Fatalf("a tool call must be run by the gateway: %d %q %v %v", code, body, calls.names, sent)
	}
	before := len(forwarded)
	for _, refused := range [][3]string{
		{http.MethodPost, "/api/artifacts/mcp", `{"id":1,"method":"tools/call","params":{"name":"publish_version"}}`},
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
	// A key the server's access check no longer accepts keeps nothing, whatever the grant table says.
	revoked = true
	for _, bad := range [][2]string{{"reader", "wrong"}, {"other", "key"}, {"reader", "key"}} {
		if resp, errDo := client(bad[0], bad[1]).Get("https://" + interceptHost + "/api/frame/artifacts"); errDo == nil {
			_ = resp.Body.Close()
			t.Errorf("a bad proxy credential opened a tunnel: %v", bad)
		}
	}
}

// recordingGateway runs no tool: it records the calls the proxy asked for, and grants only get_artifact.
type recordingGateway struct {
	*claudeconnectors.Gateway
	names []string
}

func (g *recordingGateway) CallArtifactTool(_ context.Context, _, alias, name string, _ map[string]json.RawMessage) (json.RawMessage, bool, error) {
	if name != "get_artifact" {
		return nil, false, nil
	}
	g.names = append(g.names, alias+" "+name)
	return json.RawMessage(`{"content":[{"type":"text","text":"called"}]}`), true, nil
}

// The CA can only vouch for the intercepted host, and a certificate authority someone else put in the directory is
// not used.
func TestInterceptCAIsConfinedToTheInterceptedHost(t *testing.T) {
	dir := t.TempDir()
	ca, _, err := loadCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !ca.MaxPathLenZero || len(ca.ExcludedIPRanges) != 2 || len(ca.PermittedDNSDomains) != 1 || ca.PermittedDNSDomains[0] != interceptHost {
		t.Fatalf("CA is not confined: %v %v %v", ca.MaxPathLenZero, ca.ExcludedIPRanges, ca.PermittedDNSDomains)
	}
	if err = os.Chmod(filepath.Join(dir, caKeyFile), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err = loadCA(dir); err == nil {
		t.Fatal("loaded a CA whose key others can read")
	}
	foreign := t.TempDir()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{Subject: pkix.Name{CommonName: "general root"}, NotAfter: time.Now().Add(time.Hour), IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true}
	der, err := sign(template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	_ = os.WriteFile(filepath.Join(foreign, CAFile), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	_ = os.WriteFile(filepath.Join(foreign, caKeyFile), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600)
	if _, _, err = loadCA(foreign); err == nil {
		t.Fatal("loaded an unconstrained certificate authority")
	}
}
