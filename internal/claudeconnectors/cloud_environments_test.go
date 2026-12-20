package claudeconnectors

import (
	"fmt"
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

func TestClaudeCloudEnvironmentGrants(t *testing.T) {
	ctx := t.Context()
	manager := coreauth.NewManager(nil, nil, nil)
	bindings := make(map[string]config.OAuthCapabilityAccount)
	for _, alias := range []string{"a", "b"} {
		subject, organization := "subject-"+alias, "org-"+alias
		_, err := manager.Register(ctx, &coreauth.Auth{ID: alias, Provider: "claude", Metadata: map[string]any{
			"access_token": "sk-ant-oat-" + alias, "account_uuid": subject, "organization_uuid": organization,
		}})
		if err != nil {
			t.Fatal(err)
		}
		bindings[alias] = config.OAuthCapabilityAccount{Provider: "claude", CredentialID: alias, Subject: subject, Organization: organization}
	}
	grants := []config.OAuthCapabilityGrant{
		{ClientKey: "reader", Accounts: map[string][]string{"b": {"claude.cloud.environments.read"}}},
		{ClientKey: "operator", Accounts: map[string][]string{
			"a": {"claude.cloud.environments.read"},
			"b": {"claude.cloud.environments.create", "claude.cloud.environments.update", "claude.cloud.environments.archive", "claude.cloud.environments.delete"},
		}},
	}
	cfg := &config.SDKConfig{OAuthCapabilityAccounts: bindings, OAuthCapabilityGrants: &grants}
	g := New(manager, func() *config.SDKConfig { return cfg })
	var providerCalls, mutations int
	var revoke bool
	var lastGetAlias string
	g.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		providerCalls++
		alias := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer sk-ant-oat-")
		if alias != "a" && alias != "b" {
			t.Fatal("unexpected environment credential")
		}
		body := `{"id":"env_owned","name":"Fixture","scope":"account","config":{"type":"cloud","env_vars":{"secret":"hidden"},"networking":{"type":"limited","allowed_hosts":[]}}}`
		if r.URL.String() == claudeauth.ProfileURL {
			body = fmt.Sprintf(`{"account":{"uuid":"subject-%s"},"organization":{"uuid":"org-%s"}}`, alias, alias)
			if revoke {
				delete(grants[1].Accounts, "b")
			}
		} else {
			if r.Header.Get("Anthropic-Version") != "2026-10-21" ||
				r.Header.Get("Anthropic-Beta") != "managed-agents-2026-04-01" ||
				r.Header.Get("X-Organization-UUID") != "org-"+alias {
				t.Fatal("environment request used the wrong API or organization")
			}
			if r.Method != http.MethodGet {
				mutations++
				if alias != "b" {
					t.Fatal("environment mutation switched accounts")
				}
			}
			switch {
			case r.Method == http.MethodPost && r.URL.String() == cloudEnvironmentsURL:
				data, err := io.ReadAll(r.Body)
				if err != nil || ojson.GetBytes(data, "scope").String() != "account" ||
					ojson.GetBytes(data, "config.networking.type").String() != "limited" {
					t.Fatal("environment creation did not request a private, limited Cloud environment")
				}
			case r.Method == http.MethodPost && r.URL.String() == cloudEnvironmentsURL+"/env_owned":
				data, err := io.ReadAll(r.Body)
				if err != nil || ojson.GetBytes(data, "config.networking.allowed_hosts.0").String() != "example.com" ||
					ojson.GetBytes(data, "scope").Exists() {
					t.Fatal("update did not preserve the selected network and existing scope")
				}
			case r.Method == http.MethodPost && r.URL.String() == cloudEnvironmentsURL+"/env_owned/archive":
				body = `{"id":"env_owned","archived_at":"2026-12-20T00:00:00Z"}`
			case r.Method == http.MethodDelete && r.URL.String() == cloudEnvironmentsURL+"/env_owned":
				body = `{"id":"env_owned","environment_id":"env_owned","type":"environment_deleted"}`
			case r.Method == http.MethodGet && r.URL.String() == cloudEnvironmentsURL+"/env_owned":
				lastGetAlias = alias
			default:
				t.Fatal("unexpected cloud environment endpoint")
			}
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})
	tools := map[cloudOperation]target{}
	for _, entry := range g.tools(ctx, "operator") {
		tools[entry.accountTool.cloud] = entry
	}
	if len(tools) != 5 {
		t.Fatal("environment grants did not produce separate tools")
	}
	id := map[string]json.RawMessage{"environment_id": json.RawMessage(`"env_owned"`)}
	if _, err := g.invoke(ctx, "reader", tools[cloudEnvironmentDelete], id); err == nil || providerCalls != 0 {
		t.Fatal("environment read scope reached a delete route")
	}
	if _, err := g.invoke(ctx, "operator", tools[cloudEnvironmentUpdate], map[string]json.RawMessage{
		"environment_id": id["environment_id"], "networking": json.RawMessage(`{"type":"limited","secrets":["hidden"]}`),
	}); err == nil || providerCalls != 0 {
		t.Fatal("unsupported network settings reached the provider")
	}
	for _, call := range []struct {
		operation cloudOperation
		args      map[string]json.RawMessage
	}{
		{cloudEnvironmentDetail, id},
		{cloudEnvironmentCreate, map[string]json.RawMessage{"name": json.RawMessage(`"Fixture"`)}},
		{cloudEnvironmentUpdate, map[string]json.RawMessage{
			"environment_id": id["environment_id"], "networking": json.RawMessage(`{"type":"limited","allowed_hosts":["example.com"]}`),
		}},
		{cloudEnvironmentArchive, id},
		{cloudEnvironmentDelete, id},
	} {
		lastGetAlias = ""
		raw, err := g.invoke(ctx, "operator", tools[call.operation], call.args)
		if call.operation == cloudEnvironmentDetail && lastGetAlias != "a" {
			t.Fatal("operator read used the mutation account")
		}
		if err != nil || ojson.GetBytes(raw, "structuredContent.id").String() != "env_owned" || strings.Contains(string(raw), "hidden") {
			t.Fatalf("environment operation %d failed projection or routing: %v", call.operation, err)
		}
	}
	revoke = true
	if _, err := g.invoke(ctx, "operator", tools[cloudEnvironmentDelete], id); err == nil || mutations != 4 || providerCalls != 14 {
		t.Fatal("revocation during profile verification did not stop deletion")
	}
}
