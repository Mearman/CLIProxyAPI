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

func TestClaudeCodeEnvironmentSetupGrant(t *testing.T) {
	manager := coreauth.NewManager(nil, nil, nil)
	bindings := make(map[string]config.OAuthCapabilityAccount)
	for _, alias := range []string{"a", "b"} {
		subject, org := "subject-"+alias, "org-"+alias
		_, err := manager.Register(t.Context(), &coreauth.Auth{ID: alias, Provider: "claude", Metadata: map[string]any{
			"access_token": "sk-ant-oat-" + alias, "account_uuid": subject, "organization_uuid": org,
		}})
		if err != nil {
			t.Fatal(err)
		}
		bindings[alias] = config.OAuthCapabilityAccount{Provider: "claude", CredentialID: alias, Subject: subject, Organization: org}
	}
	const setupGrant = "claude.cloud.environments.create_with_setup"
	grants := []config.OAuthCapabilityGrant{
		{ClientKey: "plain", Accounts: map[string][]string{"b": {"claude.cloud.environments.create"}}},
		{ClientKey: "operator", Accounts: map[string][]string{
			"a": {"claude.cloud.environments.read"}, "b": {setupGrant},
		}},
	}
	cfg := &config.SDKConfig{OAuthCapabilityAccounts: bindings, OAuthCapabilityGrants: &grants}
	g := New(manager, func() *config.SDKConfig { return cfg })
	var calls, writes, reads int
	revoke, incorrectOwner, shared := false, false, false
	g.client.Transport = roundTrip(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.Header.Get("Authorization") != "Bearer sk-ant-oat-b" {
			t.Fatal("setup did not use its bound account")
		}
		var body string
		switch req.URL.String() {
		case claudeauth.ProfileURL:
			body = `{"account":{"uuid":"subject-b"},"organization":{"uuid":"org-b"}}`
			if revoke {
				delete(grants[1].Accounts, "b")
			}
		case cloudEnvironmentSetupURL:
			writes++
			if req.Method != http.MethodPost || req.Header.Get("Anthropic-Beta") != "ccr-byoc-2025-07-29" ||
				req.Header.Get("X-Organization-UUID") != "org-b" {
				t.Fatal("setup request did not use the Claude Code API and bound organization")
			}
			raw, err := io.ReadAll(req.Body)
			doc := ojson.ParseBytes(raw)
			if err != nil || doc.Get("kind").String() != "anthropic_cloud" ||
				doc.Get("description").Type != ojson.String ||
				doc.Get("config.init_script").String() != "printf script-marker" ||
				doc.Get("config.environment.FIXTURE").String() != "variable-marker" ||
				doc.Get("config.network_config.allow_default_hosts").Bool() {
				t.Fatal("setup request did not preserve the script and environment configuration")
			}
			body = `{"environment_id":"env_fixture","owner_account_uuid":null,"config":{"init_script":"hidden","environment":{"SECRET":"hidden"}}}`
			if incorrectOwner {
				body = `{"environment_id":"env_fixture","owner_account_uuid":"subject-a"}`
			}
		case cloudEnvironmentsURL + "/env_fixture":
			reads++
			if req.Method != http.MethodGet || req.Header.Get("Anthropic-Beta") != "managed-agents-2026-04-01" {
				t.Fatal("setup ownership check did not use the environment detail API")
			}
			body = `{"id":"env_fixture","scope":"account","config":{"type":"cloud","init_script":"hidden","environment":{"SECRET":"hidden"}}}`
			if shared {
				body = `{"id":"env_fixture","scope":"organization"}`
			}
		default:
			t.Fatal("unexpected Claude Code environment route")
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})
	var setup target
	for _, tool := range g.tools(t.Context(), "operator") {
		if tool.accountTool.cloud == cloudEnvironmentCreateWithSetup {
			setup = tool
		}
	}
	if setup.alias != "b" || ojson.GetBytes(setup.Annotations, "readOnlyHint").Bool() {
		t.Fatal("setup was not advertised as a separately granted mutation")
	}
	args := map[string]json.RawMessage{
		"name": json.RawMessage(`"Fixture"`), "setup_script": json.RawMessage(`"printf script-marker"`),
		"environment_variables": json.RawMessage(`{"FIXTURE":"variable-marker"}`),
	}
	if _, err := g.invoke(t.Context(), "plain", setup, args); err == nil || calls != 0 {
		t.Fatal("ordinary environment creation authorized startup setup")
	}
	args["owner_account_uuid"] = json.RawMessage(`"subject-a"`)
	if _, err := g.invoke(t.Context(), "operator", setup, args); err == nil || calls != 0 {
		t.Fatal("an account override reached the provider")
	}
	delete(args, "owner_account_uuid")
	raw, err := g.invoke(t.Context(), "operator", setup, args)
	if err != nil || ojson.GetBytes(raw, "structuredContent.id").String() != "env_fixture" ||
		ojson.GetBytes(raw, "structuredContent.scope").String() != "account" || strings.Contains(string(raw), "hidden") {
		t.Fatalf("setup did not return a private, redacted environment receipt: %v", err)
	}
	incorrectOwner = true
	if _, err := g.invoke(t.Context(), "operator", setup, args); err == nil || reads != 1 {
		t.Fatal("a different provider owner was accepted")
	}
	incorrectOwner, shared = false, true
	if _, err := g.invoke(t.Context(), "operator", setup, args); err == nil || reads != 2 {
		t.Fatal("a non-private environment was accepted")
	}
	revoke = true
	if _, err := g.invoke(t.Context(), "operator", setup, args); err == nil || writes != 3 {
		t.Fatal("revocation during profile check did not stop environment setup")
	}
}
