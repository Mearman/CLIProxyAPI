package claudeconnectors

import (
	"context"
	"errors"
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

func TestClaudeCodeEnvironmentUpdateSetupGrant(t *testing.T) {
	ctx := t.Context()
	manager := coreauth.NewManager(nil, nil, nil)
	_, err := manager.Register(ctx, &coreauth.Auth{ID: "b", Provider: "claude", Metadata: map[string]any{
		"access_token": "sk-ant-oat-b", "account_uuid": "subject-b", "organization_uuid": "org-b",
	}})
	if err != nil {
		t.Fatal(err)
	}
	const grant = "claude.cloud.environments.update_setup"
	grants := []config.OAuthCapabilityGrant{
		{ClientKey: "plain", Accounts: map[string][]string{"b": {"claude.cloud.environments.update"}}},
		{ClientKey: "operator", Accounts: map[string][]string{"b": {grant}}},
	}
	cfg := &config.SDKConfig{OAuthCapabilityGrants: &grants, OAuthCapabilityAccounts: map[string]config.OAuthCapabilityAccount{
		"b": {Provider: "claude", CredentialID: "b", Subject: "subject-b", Organization: "org-b"},
	}}
	g := New(manager, func() *config.SDKConfig { return cfg })
	var calls, writes int
	shared, foreign, revoke := false, false, false
	g.client.Transport = roundTrip(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.Header.Get("Authorization") != "Bearer sk-ant-oat-b" {
			t.Fatal("startup edit used an unexpected credential")
		}
		var body string
		switch req.Method + " " + req.URL.String() {
		case "GET " + claudeauth.ProfileURL:
			body = `{"account":{"uuid":"subject-b"},"organization":{"uuid":"org-b"}}`
		case "GET " + cloudEnvironmentsURL + "/env_edit":
			body = `{"id":"env_edit","scope":"account"}`
			if shared {
				body = `{"id":"env_edit","scope":"organization"}`
			}
		case "GET " + cloudEnvironmentProvidersURL + "/env_edit":
			const current = `{"environment_id":"env_edit","owner_account_uuid":null,"name":"Existing","description":null,"config":{"environment_type":"anthropic","cwd":"/srv/project","init_script":"old hidden script","environment":{"KEEP":"hidden value","DROP":"old","ADD":"old"},"network_config":{"allowed_hosts":["example.test"]},"sub_type":"provider-value"}}`
			body = current
			if foreign {
				body = strings.Replace(current, `"owner_account_uuid":null`, `"owner_account_uuid":"subject-a"`, 1)
			}
			if revoke {
				delete(grants[1].Accounts, "b")
			}
		case "POST " + cloudEnvironmentProvidersURL + "/env_edit":
			writes++
			raw, err := io.ReadAll(req.Body)
			doc := ojson.ParseBytes(raw)
			if err != nil || req.Header.Get("Anthropic-Beta") != "ccr-byoc-2025-07-29" ||
				req.Header.Get("X-Organization-UUID") != "org-b" || doc.Get("name").String() != "Existing" ||
				doc.Get("description").Type != ojson.String || doc.Get("description").String() != "" ||
				doc.Get("config.cwd").String() != "/srv/project" || doc.Get("config.sub_type").String() != "provider-value" ||
				doc.Get("config.network_config.allowed_hosts.0").String() != "example.test" ||
				doc.Get("config.init_script").Type != ojson.Null || doc.Get("config.environment.DROP").Exists() ||
				doc.Get("config.environment.KEEP").String() != "hidden value" || doc.Get("config.environment.ADD").String() != "updated" {
				t.Fatal("startup edit failed to preserve or apply the requested settings")
			}
			body = `{"environment_id":"env_edit","name":"Existing","config":{"environment":{"KEEP":"hidden value"}}}`
		default:
			t.Fatal("unexpected startup edit provider route")
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})
	entries := g.tools(ctx, "operator")
	if len(entries) != 1 || entries[0].accountTool.cloud != cloudEnvironmentUpdateSetup {
		t.Fatal("startup edit did not expose its own grant")
	}
	entry := entries[0]
	args := map[string]json.RawMessage{
		"environment_id": json.RawMessage(`"env_edit"`), "setup_script": json.RawMessage(`null`),
		"environment_variables": json.RawMessage(`{"DROP":null,"ADD":"updated"}`),
	}
	if _, err := g.invoke(ctx, "plain", entry, args); err == nil || calls != 0 {
		t.Fatal("managed update granted access to startup configuration")
	}
	args["name"] = json.RawMessage(`"Another name"`)
	if _, err := g.invoke(ctx, "operator", entry, args); err == nil || calls != 0 {
		t.Fatal("a non-startup edit reached Anthropic")
	}
	delete(args, "name")
	unlock, err := lockCloudEnvironment(ctx, "env_edit")
	if err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = g.invoke(canceled, "operator", entry, args)
	unlock()
	if !errors.Is(err, context.Canceled) || calls != 0 {
		t.Fatal("a canceled edit waiting on the same environment reached Anthropic")
	}
	raw, err := g.invoke(ctx, "operator", entry, args)
	if err != nil || ojson.GetBytes(raw, "structuredContent.id").String() != "env_edit" || strings.Contains(string(raw), "hidden") {
		t.Fatalf("startup edit returned an unexpected receipt: %v", err)
	}
	shared = true
	if _, err := g.invoke(ctx, "operator", entry, args); err == nil || writes != 1 {
		t.Fatal("startup edit reached a shared environment")
	}
	shared, foreign = false, true
	if _, err := g.invoke(ctx, "operator", entry, args); err == nil || writes != 1 {
		t.Fatal("startup edit reached a different owner")
	}
	foreign, revoke = false, true
	if _, err := g.invoke(ctx, "operator", entry, args); err == nil || writes != 1 {
		t.Fatal("startup edit reached Anthropic after its grant was revoked")
	}
}
