package account

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestCodexWorkspaceReadsRequireSeparateAccountGrants(t *testing.T) {
	ctx := t.Context()
	manager := coreauth.NewManager(nil, nil, nil)
	bindings := make(map[string]config.OAuthCapabilityAccount)
	for _, alias := range []string{"a", "b"} {
		subject, workspace := alias+"@example.test", "workspace-"+alias
		if _, err := manager.Register(ctx, &coreauth.Auth{ID: alias, Provider: "codex", Metadata: map[string]any{
			"email": subject, "account_id": workspace, "access_token": "test-" + alias,
		}}); err != nil {
			t.Fatal(err)
		}
		bindings[alias] = config.OAuthCapabilityAccount{Provider: "codex", CredentialID: alias, Subject: subject, Organization: workspace}
	}
	grants := []config.OAuthCapabilityGrant{
		{ClientKey: "operator", Accounts: map[string][]string{"a": {"codex.workspace.config.read"}, "b": {"codex.account.settings"}}},
		{ClientKey: "basic", Accounts: map[string][]string{"a": {"codex.account.profile"}, "b": {"codex.account.profile"}}},
	}
	cfg := &config.SDKConfig{CodexAccountAppServer: "/trusted/codex", OAuthCapabilityAccounts: bindings, OAuthCapabilityGrants: &grants}
	gateway := New(manager, func() *config.SDKConfig { return cfg })
	var calls []string
	var identityMismatch, revoke bool
	gateway.query = func(_ context.Context, _ string, credential *coreauth.Auth, method string, _ any) (json.RawMessage, error) {
		calls = append(calls, credential.ID+" "+method)
		if identityMismatch {
			return nil, fmt.Errorf("account identity did not match")
		}
		if revoke {
			delete(grants[0].Accounts, credential.ID)
		}
		return json.RawMessage(`{}`), nil
	}
	gateway.queryCloud = func(_ context.Context, _ *config.SDKConfig, credential *coreauth.Auth, request codexCloudRequest) (json.RawMessage, error) {
		calls = append(calls, credential.ID+" "+request.path)
		switch request.path {
		case "/config/bundle":
			return projectCodexCloud(request, ojson.Parse(`{"config_toml":null,"requirements_toml":null}`))
		case "/settings/user":
			return projectCodexCloud(request, ojson.Parse(`{"commit_attribution_enabled":false,"user_id":"hidden"}`))
		default:
			t.Fatal("unexpected Codex provider route")
			return nil, nil
		}
	}
	entries := gateway.targets(cfg, "operator")
	if len(entries) != 2 {
		t.Fatal("granted provider reads were not exposed independently")
	}
	var workspace, settings target
	for _, entry := range entries {
		switch entry.operation.method {
		case codexWorkspaceConfiguration:
			workspace = entry
		case codexAccountSettings:
			settings = entry
		}
	}
	for _, entry := range []target{workspace, settings} {
		if entry.tool.Name == "" {
			t.Fatal("provider read was missing from discovery")
		}
		if _, err := gateway.call(ctx, "basic", entry.tool.Name, nil); err == nil {
			t.Fatal("ordinary profile grant was accepted for a separate provider read")
		}
		if _, err := gateway.call(ctx, "operator", entry.tool.Name, map[string]json.RawMessage{"account": json.RawMessage(`"b"`)}); err == nil {
			t.Fatal("provider read accepted an account override")
		}
	}
	if len(calls) != 0 {
		t.Fatal("denied requests reached the account provider")
	}
	result, err := gateway.call(ctx, "operator", workspace.tool.Name, nil)
	if err != nil || ojson.GetBytes(result, "structuredContent.defaults_configured").Type != ojson.False {
		t.Fatal("empty managed workspace configuration was not handled explicitly")
	}
	result, err = gateway.call(ctx, "operator", settings.tool.Name, nil)
	if err != nil || ojson.GetBytes(result, "structuredContent.commit_attribution_enabled").Type != ojson.False ||
		strings.Contains(string(result), "hidden") {
		t.Fatal("account preferences returned an unexpected response")
	}
	if !slices.Equal(calls, []string{"a account/read", "a /config/bundle", "b account/read", "b /settings/user"}) {
		t.Fatalf("provider calls did not preserve the account route: %v", calls)
	}
	calls, identityMismatch = nil, true
	if _, err := gateway.call(ctx, "operator", workspace.tool.Name, nil); err == nil || !slices.Equal(calls, []string{"a account/read"}) {
		t.Fatal("a workspace identity mismatch reached the provider")
	}
	calls, identityMismatch, revoke = nil, false, true
	if _, err := gateway.call(ctx, "operator", settings.tool.Name, nil); err == nil || !slices.Equal(calls, []string{"b account/read"}) {
		t.Fatal("a revoked settings grant reached the provider")
	}
}

func TestCodexWorkspaceProjectionKeepsPolicySeparateFromUnstructuredConfig(t *testing.T) {
	raw, err := json.Marshal(map[string]string{
		"config_toml": `approval_policy = "on-request"
model = "gpt-fixture"
instructions = "hidden"
[mcp_servers.internal.http_headers]
Authorization = "hidden"
[features]
apps = false
`,
		"requirements_toml": `allow_local = false
allowed_web_search_modes = []
allowed_sandbox_modes = ["read-only"]
[features]
remote_control = false
[network]
private_host = "hidden"
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := managedWorkspaceConfiguration(ojson.ParseBytes(raw))
	doc := ojson.ParseBytes(result)
	if err != nil || strings.Contains(string(result), "hidden") ||
		doc.Get("defaults.0.values.approval_policy").String() != "on-request" || doc.Get("defaults.0.values.features.apps").Type != ojson.False ||
		doc.Get("requirements.0.values.allow_local").Type != ojson.False || !doc.Get("requirements.0.values.allowed_web_search_modes").IsArray() ||
		doc.Get("requirements.0.values.allowed_sandbox_modes.0").String() != "read-only" {
		t.Fatalf("workspace policy projection returned unexpected values: %v", err)
	}
	layers, err := managedWorkspaceConfiguration(ojson.Parse(`{
		"config_toml":{"enterprise_managed":[
			{"id":"high","name":"Priority override","contents":"model = \"model-priority\""},
			{"id":"low","name":"Workspace default","contents":"model = \"model-default\""}
		]},
		"requirements_toml":{"enterprise_managed":[{"id":"managed","name":"Managed policy","contents":"[allowed_permission_profiles]\nread_only = true\nfull = false"}]}
	}`))
	ordered := ojson.ParseBytes(layers)
	if err != nil || ordered.Get("defaults.0.id").String() != "high" || ordered.Get("defaults.1.values.model").String() != "model-default" ||
		ordered.Get("requirements.0.values.allowed_permission_profiles.full").Type != ojson.False {
		t.Fatalf("managed fragments lost their provider order or policy values: %v", err)
	}

	if _, err := managedWorkspaceConfiguration(ojson.Parse(`{"requirements_toml":"[malformed", "config_toml":null}`)); err == nil {
		t.Fatal("malformed remote TOML was treated as an unset policy")
	}
	if _, err := managedWorkspaceConfiguration(ojson.Parse(`{"data":[]}`)); err == nil {
		t.Fatal("unrelated provider response was treated as an empty bundle")
	}
	defaultsOnly, err := managedWorkspaceConfiguration(ojson.Parse(`{"config_toml":{"enterprise_managed":[{"id":"one","name":"Default","contents":"model = \"fixture\""}]}}`))
	if err != nil || ojson.GetBytes(defaultsOnly, "requirements_configured").Type != ojson.False {
		t.Fatal("a defaults-only bundle did not preserve its absent requirements")
	}
	result, err = codexAccountPreferences(ojson.Parse(`{
		"branch_format":"fix/{name}", "code_review_preference":"manual", "communication_guide":"hidden",
		"custom_instructions":null, "user_id":"hidden", "security_review":{"severity_threshold":"high","token":"hidden"}
	}`))
	doc = ojson.ParseBytes(result)
	if err != nil || strings.Contains(string(result), "hidden") ||
		doc.Get("branch_format").String() != "fix/{name}" || doc.Get("communication_guide_configured").Type != ojson.True ||
		doc.Get("custom_instructions_configured").Type != ojson.False || doc.Get("security_review.severity_threshold").String() != "high" {
		t.Fatalf("account settings projection returned unexpected values: %v", err)
	}
}
