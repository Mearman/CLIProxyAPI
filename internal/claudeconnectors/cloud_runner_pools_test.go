package claudeconnectors

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	claudeauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth/claude"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestClaudeCloudRunnerPoolGrant(t *testing.T) {
	ctx := t.Context()
	manager := coreauth.NewManager(nil, nil, nil)
	_, err := manager.Register(ctx, &coreauth.Auth{ID: "b", Provider: "claude", Metadata: map[string]any{
		"access_token": "sk-ant-oat-b", "account_uuid": "subject-b", "organization_uuid": "org-b",
	}})
	if err != nil {
		t.Fatal(err)
	}
	grants := []config.OAuthCapabilityGrant{
		{ClientKey: "runner-reader", Accounts: map[string][]string{"b": {"claude.cloud.runner_pools.list"}}},
		{ClientKey: "env-reader", Accounts: map[string][]string{"b": {"claude.cloud.environments.list"}}},
	}
	cfg := &config.SDKConfig{
		OAuthCapabilityAccounts: map[string]config.OAuthCapabilityAccount{
			"b": {Provider: "claude", CredentialID: "b", Subject: "subject-b", Organization: "org-b"},
		},
		OAuthCapabilityGrants: &grants,
	}
	g := New(manager, func() *config.SDKConfig { return cfg })
	var calls, lists int
	var revoke bool
	g.client.Transport = roundTrip(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.Method != http.MethodGet || req.Header.Get("Authorization") != "Bearer sk-ant-oat-b" {
			t.Fatal("runner inventory used an unexpected method or credential")
		}
		var body string
		switch req.URL.String() {
		case claudeauth.ProfileURL:
			body = `{"account":{"uuid":"subject-b"},"organization":{"uuid":"org-b"}}`
			if revoke {
				delete(grants[0].Accounts, "b")
			}
		case cloudRunnerPoolsURL:
			lists++
			if req.Header.Get("Anthropic-Beta") != "ccr-byoc-2025-07-29" ||
				req.Header.Get("X-Organization-UUID") != "org-b" {
				t.Fatal("runner inventory used the wrong provider route or organization")
			}
			body = `{"pools":[{"pool_id":"ccpool_fixture","name":"Runner fixture","alive_runner_count":2,"environment_secret":"hidden"}],"resume_token":"hidden"}`
		default:
			t.Fatal("unexpected runner inventory endpoint")
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})
	entries := g.tools(ctx, "runner-reader")
	if len(entries) != 1 || entries[0].accountTool.cloud != cloudRunnerPools {
		t.Fatal("runner inventory grant did not expose its independent catalog entry")
	}
	if _, err := g.invoke(ctx, "env-reader", entries[0], nil); err == nil || calls != 0 {
		t.Fatal("environment inventory granted runner pool access")
	}
	if _, err := g.invoke(ctx, "runner-reader", entries[0], map[string]json.RawMessage{
		"account": json.RawMessage(`"override"`),
	}); err == nil || calls != 0 {
		t.Fatal("an account override reached the provider")
	}
	raw, err := g.invoke(ctx, "runner-reader", entries[0], nil)
	if err != nil || ojson.GetBytes(raw, "structuredContent.data.0.pool_id").String() != "ccpool_fixture" ||
		ojson.GetBytes(raw, "structuredContent.data.0.alive_runner_count").Int() != 2 || strings.Contains(string(raw), "hidden") {
		t.Fatalf("runner inventory returned unexpected fields: %v", err)
	}
	revoke = true
	if _, err := g.invoke(ctx, "runner-reader", entries[0], nil); err == nil || lists != 1 {
		t.Fatal("runner inventory continued after grant revocation")
	}
}
