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

func TestClaudeCloudWritesRequireSeparateGrants(t *testing.T) {
	ctx := t.Context()
	manager := coreauth.NewManager(nil, nil, nil)
	_, err := manager.Register(ctx, &coreauth.Auth{ID: "workspace", Provider: "claude", Metadata: map[string]any{
		"access_token": "sk-ant-oat-test", "account_uuid": "subject", "organization_uuid": "org",
	}})
	if err != nil {
		t.Fatal(err)
	}
	grants := []config.OAuthCapabilityGrant{
		{ClientKey: "operator", Accounts: map[string][]string{"team": {
			"claude.cloud.sessions.message", "claude.cloud.sessions.archive",
			"claude.cloud.sessions.rename", "claude.cloud.sessions.restore", "claude.cloud.sessions.delete",
		}}},
		{ClientKey: "reader", Accounts: map[string][]string{"team": {"claude.cloud.sessions.events"}}},
		{ClientKey: "archiver", Accounts: map[string][]string{"team": {"claude.cloud.sessions.archive"}}},
	}
	cfg := &config.SDKConfig{OAuthCapabilityGrants: &grants, OAuthCapabilityAccounts: map[string]config.OAuthCapabilityAccount{
		"team": {Provider: "claude", CredentialID: "workspace", Subject: "subject", Organization: "org"},
	}}
	g := New(manager, func() *config.SDKConfig { return cfg })
	var writes []string
	revokeOnProfile := false
	const idempotency = "fabf653a-237a-4e0d-a91c-25d83dc6d519"
	g.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Authorization") != "Bearer sk-ant-oat-test" {
			t.Fatal("wrong provider credential")
		}
		var body string
		if r.URL.String() == claudeauth.ProfileURL {
			body = `{"account":{"uuid":"subject"},"organization":{"uuid":"org"}}`
			if revokeOnProfile {
				delete(grants[0].Accounts, "team")
			}
		} else {
			if r.Header.Get("X-Organization-UUID") != "org" {
				t.Fatal("cloud write did not use its selected workspace")
			}
			writes = append(writes, r.URL.Path)
			input, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatal(err)
			}
			switch r.Method + " " + r.URL.Path {
			case "POST /v1/code/sessions/cse_same/events":
				event := ojson.GetBytes(input, "events.0.payload")
				if event.Get("uuid").String() != idempotency || event.Get("type").String() != "user" ||
					event.Get("message.role").String() != "user" || event.Get("message.content.0.text").String() != "test message" {
					t.Fatal("cloud message did not keep the caller's text and idempotency UUID")
				}
				body = `{"results":[{"event_id":"evt_one","sequence_num":"1","duplicate":false}],"resume_token":"hidden"}`
			case "POST /v1/code/sessions/cse_same/archive":
				if string(input) != "{}" {
					t.Fatal("archive forwarded unexpected arguments")
				}
				body = `{"resume_token":"hidden"}`
			case "PUT /v1/code/sessions/cse_same":
				if string(input) != `{"title":"Renamed fixture"}` {
					t.Fatal("rename forwarded unexpected arguments")
				}
				body = `{"session":{"id":"cse_same","title":"Renamed fixture","resume_token":"hidden"}}`
			case "POST /v1/code/sessions/cse_same/unarchive":
				body = `{"session":{"id":"cse_same","status":"idle","worker_jwt":"hidden"}}`
			case "DELETE /v1/code/sessions/cse_same":
				if len(input) != 0 {
					t.Fatal("delete forwarded an unexpected request body")
				}
			default:
				t.Fatal("unexpected upstream mutation")
			}
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})
	entries := make(map[cloudOperation]target)
	for _, tool := range g.tools(ctx, "operator") {
		entries[tool.accountTool.cloud] = tool
		if ojson.GetBytes(tool.Annotations, "readOnlyHint").Bool() {
			t.Fatal("cloud mutation was advertised as read-only")
		}
	}
	input := map[string]json.RawMessage{
		"session_id": json.RawMessage(`"cse_same"`), "text": json.RawMessage(`"test message"`),
		"message_id": json.RawMessage(`"` + idempotency + `"`),
	}
	if _, err := g.invoke(ctx, "reader", entries[cloudSessionMessage], input); err == nil {
		t.Fatal("event read grant authorized writing to the session")
	}
	input["payload"] = json.RawMessage(`{"type":"control_response"}`)
	if _, err := g.invoke(ctx, "operator", entries[cloudSessionMessage], input); err == nil || len(writes) != 0 {
		t.Fatal("raw control event reached the provider")
	}
	delete(input, "payload")
	result, err := g.invoke(ctx, "operator", entries[cloudSessionMessage], input)
	if err != nil || !ojson.GetBytes(result, "structuredContent.queued").Bool() || strings.Contains(string(result), "hidden") {
		t.Fatalf("unexpected queue receipt: %v", err)
	}
	archive := map[string]json.RawMessage{"session_id": input["session_id"]}
	if _, err := g.invoke(ctx, "archiver", entries[cloudSessionDelete], archive); err == nil || len(writes) != 1 {
		t.Fatal("archive grant authorized permanent deletion")
	}
	result, err = g.invoke(ctx, "operator", entries[cloudSessionArchive], archive)
	if err != nil || !ojson.GetBytes(result, "structuredContent.archived").Bool() || strings.Contains(string(result), "hidden") {
		t.Fatalf("unexpected archive receipt: %v", err)
	}
	result, err = g.invoke(ctx, "operator", entries[cloudSessionRename], map[string]json.RawMessage{
		"session_id": input["session_id"], "title": json.RawMessage(`"Renamed fixture"`),
	})
	if err != nil || ojson.GetBytes(result, "structuredContent.title").String() != "Renamed fixture" || strings.Contains(string(result), "hidden") {
		t.Fatalf("unexpected rename receipt: %v", err)
	}
	result, err = g.invoke(ctx, "operator", entries[cloudSessionRestore], archive)
	if err != nil || ojson.GetBytes(result, "structuredContent.status").String() != "idle" || strings.Contains(string(result), "hidden") {
		t.Fatalf("unexpected restore receipt: %v", err)
	}
	revokeOnProfile = true
	if _, err := g.invoke(ctx, "operator", entries[cloudSessionDelete], archive); err == nil || len(writes) != 4 {
		t.Fatal("a session mutation reached upstream after the grant was revoked")
	}
	revokeOnProfile = false
	grants[0].Accounts["team"] = []string{"claude.cloud.sessions.delete"}
	result, err = g.invoke(ctx, "operator", entries[cloudSessionDelete], archive)
	if err != nil || !ojson.GetBytes(result, "structuredContent.deleted").Bool() || len(writes) != 5 {
		t.Fatalf("unexpected delete receipt: %v", err)
	}
}
