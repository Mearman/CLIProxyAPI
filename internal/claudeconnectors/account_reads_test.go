package claudeconnectors

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	claudeauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth/claude"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestClaudeSubscriptionAccountGrants(t *testing.T) {
	ctx := t.Context()
	manager := coreauth.NewManager(nil, nil, nil)
	accounts := make(map[string]config.OAuthCapabilityAccount)
	for _, id := range []string{"a", "b"} {
		_, err := manager.Register(ctx, &coreauth.Auth{ID: id, Provider: "claude", Metadata: map[string]any{
			"access_token": "sk-ant-oat-" + id, "account_uuid": "subject-" + id, "organization_uuid": "org",
		}})
		if err != nil {
			t.Fatal(err)
		}
		accounts[id] = config.OAuthCapabilityAccount{Provider: "claude", CredentialID: id, Subject: "subject-" + id, Organization: "org"}
	}
	grants := []config.OAuthCapabilityGrant{
		{ClientKey: "first", Accounts: map[string][]string{"a": {"claude.account.profile"}, "b": {"claude.account.usage"}}},
		{ClientKey: "second", Accounts: map[string][]string{"a": {"claude.account.usage"}}},
	}
	cfg := &config.SDKConfig{OAuthCapabilityAccounts: accounts, OAuthCapabilityGrants: &grants}
	gateway := New(manager, func() *config.SDKConfig { return cfg })
	calls := 0
	rejectProfile := false
	gateway.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != http.MethodGet || r.Header.Get("Anthropic-Beta") != "oauth-2025-04-20" {
			t.Fatalf("unexpected subscription request %s %s", r.Method, r.URL)
		}
		var body string
		switch r.URL.String() {
		case claudeauth.ProfileURL:
			account := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer sk-ant-oat-")
			if account != "a" && account != "b" {
				t.Fatal("profile read used an ungranted credential")
			}
			subject := "subject-" + account
			if rejectProfile {
				subject = "different-subject"
			}
			body = fmt.Sprintf(`{"account":{"uuid":%q},"organization":{"uuid":"org","rate_limit_tier":"max"},"private":"discarded"}`, subject)
		case usageURL:
			used := 5
			if r.Header.Get("Authorization") == "Bearer sk-ant-oat-b" {
				used = 17
			}
			body = fmt.Sprintf(`{"five_hour":{"utilization":%d},"private":"discarded"}`, used)
		default:
			t.Fatalf("unexpected discovery on %s", r.URL)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})
	targets := gateway.tools(ctx, "first")
	if len(targets) != 2 || calls != 0 {
		t.Fatal("subscription catalog should only list granted local tools")
	}
	_, local := gateway.PrepareLocal(ctx, "first", []byte(`{"messages":[{"role":"user","content":"show usage"}]}`))
	if local == nil || !local.Owns(targets[0].Name) || !local.Owns(targets[1].Name) {
		t.Fatal("native Claude Messages did not expose granted subscription reads")
	}
	profile, usage := targets[0], targets[1]
	if profile.alias != "a" {
		profile, usage = usage, profile
	}
	call := func(key, name string) []byte {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, ClientPath, strings.NewReader(fmt.Sprintf(
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":{}}}`, name)))
		rec := httptest.NewRecorder()
		gateway.ServeClient(rec, req, key)
		return rec.Body.Bytes()
	}
	if result := call("second", usage.Name); !ojson.GetBytes(result, "error").Exists() || calls != 0 {
		t.Fatal("another account's usage tool name bypassed the grant")
	}
	if _, err := gateway.invoke(ctx, "first", usage, map[string]json.RawMessage{"account": json.RawMessage(`"a"`)}); err == nil || calls != 0 {
		t.Fatal("the tool accepted an account override")
	}
	result := call("first", usage.Name)
	if ojson.GetBytes(result, "result.structuredContent.five_hour.utilization").Int() != 17 ||
		ojson.GetBytes(result, "result.structuredContent.private").Exists() {
		t.Fatal("usage read returned data outside the selected account and response fields")
	}
	result = call("first", profile.Name)
	if ojson.GetBytes(result, "result.structuredContent.account.uuid").String() != "subject-a" ||
		ojson.GetBytes(result, "result.structuredContent.private").Exists() {
		t.Fatal("profile read did not return the selected account's profile")
	}
	rejectProfile = true
	if _, err := gateway.invoke(ctx, "first", usage, nil); err == nil || calls != 4 {
		t.Fatal("an OAuth profile with a different identity was accepted")
	}
	delete(grants[0].Accounts, "b")
	if _, err := gateway.invoke(ctx, "first", usage, nil); err == nil || calls != 4 {
		t.Fatal("a previously injected usage tool bypassed revocation")
	}
}
