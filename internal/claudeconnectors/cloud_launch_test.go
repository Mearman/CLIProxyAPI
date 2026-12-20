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

func TestClaudeCloudLaunchAndEnvironmentGrants(t *testing.T) {
	ctx := t.Context()
	manager := coreauth.NewManager(nil, nil, nil)
	if _, err := manager.Register(ctx, &coreauth.Auth{ID: "team", Provider: "claude", Metadata: map[string]any{
		"access_token": "sk-ant-oat-team", "account_uuid": "subject", "organization_uuid": "org",
	}}); err != nil {
		t.Fatal(err)
	}
	grants := []config.OAuthCapabilityGrant{
		{ClientKey: "launcher", Accounts: map[string][]string{"team": {"claude.cloud.sessions.create"}}},
		{ClientKey: "inventory", Accounts: map[string][]string{"team": {"claude.cloud.environments.list"}}},
	}
	cfg := &config.SDKConfig{OAuthCapabilityGrants: &grants, OAuthCapabilityAccounts: map[string]config.OAuthCapabilityAccount{
		"team": {Provider: "claude", CredentialID: "team", Subject: "subject", Organization: "org"},
	}}
	g := New(manager, func() *config.SDKConfig { return cfg })
	mutations := 0
	g.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Authorization") != "Bearer sk-ant-oat-team" {
			t.Fatal("wrong provider credential")
		}
		var body string
		switch {
		case r.URL.String() == claudeauth.ProfileURL:
			body = `{"account":{"uuid":"subject"},"organization":{"uuid":"org"}}`
		case strings.HasPrefix(r.URL.String(), cloudEnvironmentsURL+"?"):
			if r.Method != http.MethodGet || r.Header.Get("Anthropic-Beta") != "managed-agents-2026-04-01" ||
				r.Header.Get("Anthropic-Version") != "2026-10-21" || r.Header.Get("X-Organization-UUID") != "org" ||
				r.URL.Query().Get("page") != "page_token=" || r.URL.Query().Get("include_archived") != "false" {
				t.Fatal("environment request omitted its provider contract")
			}
			body = `{"data":[{"id":"env_demo","name":"Example","config":{"type":"cloud","credentials":"hidden"}}],"next_page":"next"}`
		case r.URL.String() == cloudSessionsURL:
			mutations++
			raw, err := io.ReadAll(r.Body)
			if err != nil || r.Method != http.MethodPost || r.Header.Get("X-Organization-UUID") != "org" ||
				ojson.GetBytes(raw, "environment_id").String() != "env_demo" ||
				ojson.GetBytes(raw, "events.0.payload.message.content.0.text").String() != "Respond with the fixture" ||
				!ojson.GetBytes(raw, "session_context.sources").IsArray() {
				t.Fatal("cloud launch did not use the selected environment and user message")
			}
			body = `{"session":{"id":"cse_created","title":"Fixture","worker_jwt":"hidden"}}`
		default:
			t.Fatal("unexpected provider route")
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	launch := g.tools(ctx, "launcher")
	inventory := g.tools(ctx, "inventory")
	if len(launch) != 1 || len(inventory) != 1 {
		t.Fatal("environment and launch grants did not isolate catalog entries")
	}
	args := map[string]json.RawMessage{
		"environment_id": json.RawMessage(`"env_demo"`), "title": json.RawMessage(`"Fixture"`),
		"text": json.RawMessage(`"Respond with the fixture"`),
	}
	if _, err := g.invoke(ctx, "inventory", launch[0], args); err == nil || mutations != 0 {
		t.Fatal("the environment inventory grant authorized a launch")
	}
	args["session_context"] = json.RawMessage(`{"sources":[{"url":"unexpected"}]}`)
	if _, err := g.invoke(ctx, "launcher", launch[0], args); err == nil || mutations != 0 {
		t.Fatal("arbitrary launch context reached the provider")
	}
	delete(args, "session_context")
	result, err := g.invoke(ctx, "inventory", inventory[0], map[string]json.RawMessage{
		"cursor": json.RawMessage(`"page_token="`), "include_archived": json.RawMessage(`false`),
	})
	if err != nil || ojson.GetBytes(result, "structuredContent.data.0.kind").String() != "cloud" ||
		ojson.GetBytes(result, "structuredContent.next_cursor").String() != "next" || strings.Contains(string(result), "hidden") {
		t.Fatalf("environment inventory returned unexpected data: %v", err)
	}
	result, err = g.invoke(ctx, "launcher", launch[0], args)
	if err != nil || mutations != 1 || !strings.Contains(string(result), "cse_created") || strings.Contains(string(result), "hidden") {
		t.Fatalf("launch did not return the new session summary: %v", err)
	}
}
