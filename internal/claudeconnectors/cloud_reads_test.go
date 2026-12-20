package claudeconnectors

import (
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	claudeauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth/claude"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestClaudeCloudSessionReadGrants(t *testing.T) {
	ctx := t.Context()
	manager := coreauth.NewManager(nil, nil, nil)
	bindings := make(map[string]config.OAuthCapabilityAccount)
	for _, id := range []string{"a", "b"} {
		org := "org-" + id
		if _, err := manager.Register(ctx, &coreauth.Auth{ID: id, Provider: "claude", Metadata: map[string]any{
			"access_token": "sk-ant-oat-" + id, "account_uuid": id, "organization_uuid": org,
		}}); err != nil {
			t.Fatal(err)
		}
		bindings[id] = config.OAuthCapabilityAccount{Provider: "claude", CredentialID: id, Subject: id, Organization: org}
	}
	grants := []config.OAuthCapabilityGrant{
		{ClientKey: "reader", Accounts: map[string][]string{
			"a": {"claude.cloud.sessions.list"},
			"b": {"claude.cloud.sessions.read", "claude.cloud.sessions.events"},
		}},
		{ClientKey: "other", Accounts: map[string][]string{"a": {"claude.cloud.sessions.events"}}},
	}
	cfg := &config.SDKConfig{OAuthCapabilityAccounts: bindings, OAuthCapabilityGrants: &grants}
	g := New(manager, func() *config.SDKConfig { return cfg })
	var calls []string
	profileMismatch := false
	revokeDuringRead := false
	g.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		id := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer sk-ant-oat-")
		calls = append(calls, id+" "+r.URL.Path)
		if r.URL.Host != "api.anthropic.com" || r.Method != http.MethodGet {
			t.Fatal("cloud read reached an unexpected endpoint")
		}
		var body string
		if r.URL.String() == claudeauth.ProfileURL {
			subject := id
			if profileMismatch {
				subject = "other-subject"
			}
			body = fmt.Sprintf(`{"account":{"uuid":%q},"organization":{"uuid":%q}}`, subject, "org-"+id)
		} else {
			if r.Header.Get("X-Organization-UUID") != "org-"+id || r.Header.Get("Anthropic-Beta") != "ccr-byoc-2025-07-29" {
				t.Fatal("cloud request did not use the selected workspace")
			}
			switch r.URL.Path {
			case "/v1/code/sessions":
				if r.URL.Query().Get("cursor") != "page?x=y" || r.URL.Query().Get("limit") != "7" {
					t.Fatal("cloud pagination parameters were not encoded")
				}
				body = `{"data":[{"id":"cse_same","title":"A","config":{"secret":"hidden"}}],"next_cursor":"page-b","resume_token":"hidden"}`
			case "/v1/code/sessions/cse_same":
				body = `{"response_shape":{"id":"cse_same","title":"B","config":{"secret":"hidden"}}}`
			case "/v1/code/sessions/cse_same/events":
				body = `{"data":[{"event_id":"evt-1","event_type":"assistant","payload":{"type":"assistant","message":{"content":[{"type":"text","text":"B transcript"}]},"session_token":"hidden"}},{"event_id":"evt-2","event_type":"system","payload":{"type":"system","worker_token":"hidden"}}],"next_cursor":"older","resume_cursor":"hidden"}`
				if revokeDuringRead {
					delete(grants[0].Accounts, "b")
				}
			default:
				t.Fatal("unexpected cloud read")
			}
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	tools := make(map[cloudOperation]target)
	for _, tool := range g.tools(ctx, "reader") {
		tools[tool.accountTool.cloud] = tool
	}
	if len(calls) != 0 || len(tools) != 3 {
		t.Fatal("cloud catalog should expose only the granted tools without upstream discovery")
	}
	sessionArgs := map[string]json.RawMessage{"session_id": json.RawMessage(`"cse_same"`)}
	if _, err := g.invoke(ctx, "other", tools[cloudSessionEvents], sessionArgs); err == nil || len(calls) != 0 {
		t.Fatal("another principal reached the cloud account with a guessed tool name")
	}
	invalidArgs := map[string]json.RawMessage{"session_id": json.RawMessage(`"cse_../bad"`)}
	if _, err := g.invoke(ctx, "reader", tools[cloudSessionDetail], invalidArgs); err == nil || len(calls) != 0 {
		t.Fatal("malformed session ID reached upstream")
	}
	profileMismatch = true
	if _, err := g.invoke(ctx, "reader", tools[cloudSessionDetail], sessionArgs); err == nil ||
		!slices.Equal(calls, []string{"b /api/oauth/profile"}) {
		t.Fatal("cloud metadata was fetched using a mismatched profile")
	}
	profileMismatch = false
	calls = nil
	for _, probe := range []struct {
		op     cloudOperation
		args   map[string]json.RawMessage
		field  string
		expect string
	}{
		{cloudSessionList, map[string]json.RawMessage{"cursor": json.RawMessage(`"page?x=y"`), "limit": json.RawMessage(`7`)}, "data.0.title", "A"},
		{cloudSessionDetail, sessionArgs, "title", "B"},
		{cloudSessionEvents, sessionArgs, "data.0.message.content.0.text", "B transcript"},
	} {
		result, err := g.invoke(ctx, "reader", tools[probe.op], probe.args)
		if err != nil || strings.Contains(string(result), "hidden") ||
			ojson.GetBytes(result, "structuredContent."+probe.field).String() != probe.expect {
			t.Fatalf("cloud read failed or returned control data: %v", err)
		}
	}
	if !slices.Equal(calls, []string{
		"a /api/oauth/profile", "a /v1/code/sessions",
		"b /api/oauth/profile", "b /v1/code/sessions/cse_same",
		"b /api/oauth/profile", "b /v1/code/sessions/cse_same/events",
	}) {
		t.Fatalf("cloud operations reached the wrong account: %v", calls)
	}
	revokeDuringRead = true
	if result, err := g.invoke(ctx, "reader", tools[cloudSessionEvents], sessionArgs); err == nil || len(result) != 0 {
		t.Fatal("an in-flight cloud response was returned after revocation")
	}
}
