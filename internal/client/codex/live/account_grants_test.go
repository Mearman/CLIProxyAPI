package live

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestRealtimeAccountGrantsPinCallsAndContinuations(t *testing.T) {
	manager := auth.NewManager(nil, &apiKeyFirstSelector{}, nil)
	executor := &captureExecutor{responseBody: io.NopCloser(strings.NewReader("v=0\r\na=ice-lite\r\n"))}
	manager.RegisterExecutor(executor)
	accounts := make(map[string]config.OAuthCapabilityAccount)
	for _, alias := range []string{"one", "two"} {
		registerCredential(t, manager, &auth.Auth{
			ID: alias, Provider: "codex", Status: auth.StatusActive,
			Metadata: map[string]any{"access_token": "token-" + alias, "email": alias + "@example.test", "account_id": "workspace"},
		})
		accounts[alias] = config.OAuthCapabilityAccount{Provider: "codex", CredentialID: alias,
			Subject: alias + "@example.test", Organization: "workspace"}
	}
	grants := []config.OAuthCapabilityGrant{
		{ClientKey: "first", Accounts: map[string][]string{"one": {realtimeCapability}, "two": {realtimeCapability}}},
		{ClientKey: "second", Accounts: map[string][]string{"two": {realtimeCapability}}},
	}
	cfg := &config.Config{SDKConfig: config.SDKConfig{OAuthCapabilityAccounts: accounts, OAuthCapabilityGrants: &grants}}
	handler := NewHandler(manager, cfg)
	t.Cleanup(handler.Close)
	router := gin.New()
	authenticated := func(c *gin.Context) {
		c.Set("userApiKey", c.GetHeader("Authorization"))
		c.Set("accessProvider", "static")
	}
	router.POST("/v1/live", authenticated, handler.Handle)
	router.POST("/v1/realtime/calls/:call_id/hangup", authenticated, handler.HandleHangup)
	request := func(path, key, alias string) *httptest.ResponseRecorder {
		t.Helper()
		body := multipartBody("boundary", "v=0\r\na=setup:actpass", `{"model":"gpt-live-1-codex"}`)
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Authorization", key)
		req.Header.Set("Content-Type", "multipart/form-data; boundary=boundary")
		if alias != "" {
			req.Header.Set(realtimeAccountHeader, alias)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}
	const hangup = "/v1/realtime/calls/call-123/hangup"
	for _, tc := range []struct{ client, alias string }{{"first", ""}, {"second", "one"}, {"unknown", "two"}} {
		if w := request("/v1/live", tc.client, tc.alias); w.Code != http.StatusForbidden || executor.httpCalls.Load() != 0 {
			t.Fatalf("invalid account choice reached upstream: %d %s", w.Code, w.Body.String())
		}
	}
	if w := request("/v1/live", "first", "two"); w.Code != http.StatusCreated || executor.selectedAuth.ID != "two" ||
		executor.request.Header.Get(realtimeAccountHeader) != "" || executor.httpCalls.Load() != 1 {
		t.Fatalf("call did not pin the requested upstream account: %d %s", w.Code, w.Body.String())
	}
	for _, tc := range []struct{ client, alias string }{{"first", "one"}, {"second", "two"}} {
		if w := request(hangup, tc.client, tc.alias); w.Code != http.StatusForbidden || executor.httpCalls.Load() != 1 {
			t.Fatalf("unauthorized continuation reached upstream: %d %s", w.Code, w.Body.String())
		}
	}
	executor.responseBody = io.NopCloser(strings.NewReader(`{"status":"ok"}`))
	if w := request(hangup, "first", ""); w.Code != http.StatusCreated ||
		executor.selectedAuth.ID != "two" || executor.httpCalls.Load() != 2 {
		t.Fatalf("retained call did not use its original account: %d %s", w.Code, w.Body.String())
	}
	executor.responseBody = io.NopCloser(strings.NewReader("v=0\r\na=ice-lite\r\n"))
	if w := request("/v1/live", "first", "two"); w.Code != http.StatusCreated || executor.httpCalls.Load() != 3 {
		t.Fatalf("could not establish a second retained call: %d %s", w.Code, w.Body.String())
	}
	updated := cfg.CloneForRuntime()
	delete((*updated.OAuthCapabilityGrants)[0].Accounts, "two")
	if err := handler.UpdateConfig(updated); err != nil {
		t.Fatal(err)
	}
	if w := request(hangup, "first", ""); w.Code != http.StatusForbidden || executor.httpCalls.Load() != 3 {
		t.Fatalf("revocation did not stop a retained call: %d %s", w.Code, w.Body.String())
	}
}

func TestRealtimeClientSecretCannotSwitchAccounts(t *testing.T) {
	manager := auth.NewManager(nil, nil, nil)
	registerCredential(t, manager, &auth.Auth{
		ID: "credential", Provider: "codex", Status: auth.StatusActive,
		Metadata: map[string]any{"access_token": "token", "email": "person@example.test", "account_id": "workspace"},
	})
	account := config.OAuthCapabilityAccount{Provider: "codex", CredentialID: "credential", Subject: "person@example.test", Organization: "workspace"}
	grants := []config.OAuthCapabilityGrant{{ClientKey: "issuer", Accounts: map[string][]string{"team": {realtimeCapability}, "alternate": {realtimeCapability}}}}
	handler := NewHandler(manager, &config.Config{SDKConfig: config.SDKConfig{
		OAuthCapabilityAccounts: map[string]config.OAuthCapabilityAccount{"team": account, "alternate": account}, OAuthCapabilityGrants: &grants,
	}})
	t.Cleanup(handler.Close)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodGet, "/v1/realtime", nil)
	c.Set("userApiKey", "issuer")
	minted := accountScope{alias: "team", account: account}
	c.Set(ClientSecretAccountContextKey, minted)
	if scope, err := handler.resolveAccountScope(c, accountScope{}); err != nil || scope != minted {
		t.Fatalf("secret did not retain its account: %v", err)
	}
	c.Request.Header.Set(realtimeAccountHeader, "alternate")
	if _, err := handler.resolveAccountScope(c, accountScope{}); err == nil {
		t.Fatal("secret accepted a different account alias")
	}
	c.Request.Header.Del(realtimeAccountHeader)
	c.Set(ClientSecretAccountContextKey, accountScope{})
	if _, err := handler.resolveAccountScope(c, accountScope{}); err == nil {
		t.Fatal("unscoped secret became scoped after the grants were enabled")
	}
}
