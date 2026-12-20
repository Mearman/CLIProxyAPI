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

func TestClaudeCloudSharedEnvironmentGrants(t *testing.T) {
	ctx := t.Context()
	manager := coreauth.NewManager(nil, nil, nil)
	if _, err := manager.Register(ctx, &coreauth.Auth{ID: "a", Provider: "claude", Metadata: map[string]any{
		"access_token": "sk-ant-oat-a", "account_uuid": "subject-a", "organization_uuid": "org-a",
	}}); err != nil {
		t.Fatal(err)
	}
	grants := []config.OAuthCapabilityGrant{
		{ClientKey: "private", Accounts: map[string][]string{"a": {"claude.cloud.environments.create", "claude.cloud.environments.update", "claude.cloud.environments.delete"}}},
		{ClientKey: "shared", Accounts: map[string][]string{"a": {"claude.cloud.environments.create_shared", "claude.cloud.environments.update_shared", "claude.cloud.environments.archive_shared", "claude.cloud.environments.delete_shared"}}},
	}
	cfg := &config.SDKConfig{OAuthCapabilityAccounts: map[string]config.OAuthCapabilityAccount{
		"a": {Provider: "claude", CredentialID: "a", Subject: "subject-a", Organization: "org-a"},
	}, OAuthCapabilityGrants: &grants}
	g := New(manager, func() *config.SDKConfig { return cfg })
	scopes := map[string]string{"env_private": "account", "env_shared": "organization"}
	var mutations int
	var createdScopes []string
	g.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		body := `{"account":{"uuid":"subject-a"},"organization":{"uuid":"org-a"}}`
		if r.URL.String() != claudeauth.ProfileURL {
			id := strings.TrimPrefix(r.URL.Path, "/v1/environments/")
			id, _, _ = strings.Cut(id, "/")
			switch {
			case r.Method == http.MethodPost && r.URL.String() == cloudEnvironmentsURL:
				data, _ := io.ReadAll(r.Body)
				if ojson.GetBytes(data, "config.networking.type").String() != "limited" {
					t.Fatal("creation did not request a limited environment")
				}
				createdScopes = append(createdScopes, ojson.GetBytes(data, "scope").String())
				body = `{"id":"env_shared","scope":"organization"}`
			case r.Method == http.MethodGet:
				body = `{"id":"` + id + `","scope":"` + scopes[id] + `"}`
			case r.Method == http.MethodDelete:
				mutations++
				body = `{"id":"` + id + `","environment_id":"` + id + `","type":"environment_deleted"}`
			default:
				mutations++
				body = `{"id":"` + id + `","scope":"` + scopes[id] + `"}`
			}
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})
	byOperation := func(principal string) map[cloudOperation]target {
		tools := map[cloudOperation]target{}
		for _, entry := range g.tools(ctx, principal) {
			tools[entry.accountTool.cloud] = entry
		}
		return tools
	}
	private, shared := byOperation("private"), byOperation("shared")
	if len(private) != 3 || len(shared) != 4 {
		t.Fatal("private and shared grants did not produce separate tools")
	}
	id := func(value string) map[string]json.RawMessage {
		return map[string]json.RawMessage{"environment_id": json.RawMessage(`"` + value + `"`)}
	}
	if _, err := g.invoke(ctx, "private", private[cloudEnvironmentDelete], id("env_shared")); err == nil || mutations != 0 {
		t.Fatal("a private-environment grant deleted a shared environment")
	}
	if _, err := g.invoke(ctx, "shared", shared[cloudEnvironmentDeleteShared], id("env_private")); err == nil || mutations != 0 {
		t.Fatal("a shared-environment grant deleted a private environment")
	}
	name := map[string]json.RawMessage{"name": json.RawMessage(`"Fixture"`)}
	if _, err := g.invoke(ctx, "private", private[cloudEnvironmentCreate], name); err != nil {
		t.Fatal(err)
	}
	if _, err := g.invoke(ctx, "shared", shared[cloudEnvironmentCreateShared], name); err != nil {
		t.Fatal(err)
	}
	if len(createdScopes) != 2 || createdScopes[0] != "account" || createdScopes[1] != "organization" {
		t.Fatalf("creation scopes did not follow the grant: %v", createdScopes)
	}
	for _, call := range []struct {
		principal string
		tools     map[cloudOperation]target
		operation cloudOperation
		id        string
	}{
		{"private", private, cloudEnvironmentDelete, "env_private"},
		{"shared", shared, cloudEnvironmentDeleteShared, "env_shared"},
		{"shared", shared, cloudEnvironmentArchiveShared, "env_shared"},
	} {
		if _, err := g.invoke(ctx, call.principal, call.tools[call.operation], id(call.id)); err != nil {
			t.Fatalf("operation %d on its own scope failed: %v", call.operation, err)
		}
	}
}
