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

func TestClaudeCloudRepositoryGrant(t *testing.T) {
	for _, tc := range []struct {
		name         string
		repository   string
		revision     string
		revokeAtAuth bool
		wantLaunches int
	}{
		{name: "default branch", repository: "octo/repo", wantLaunches: 1},
		{name: "named revision", repository: "octo/repo.name", revision: "release/1.2", wantLaunches: 1},
		{name: "not a GitHub path", repository: "https://example.com/octo/repo"},
		{name: "traversal", repository: "octo/../repo"},
		{name: "missing owner", repository: "repo"},
		{name: "option-like revision", repository: "octo/repo", revision: "--upload-pack=x"},
		{name: "revoked before launch", repository: "octo/repo", revokeAtAuth: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			manager := coreauth.NewManager(nil, nil, nil)
			grants := []config.OAuthCapabilityGrant{
				{ClientKey: "ordinary", Accounts: map[string][]string{"b": {"claude.cloud.sessions.create"}}},
				{ClientKey: "repository", Accounts: map[string][]string{"b": {cloudRepositoryCapability}}},
			}
			cfg := &config.SDKConfig{OAuthCapabilityGrants: &grants, OAuthCapabilityAccounts: map[string]config.OAuthCapabilityAccount{
				"a": {Provider: "claude", CredentialID: "a", Subject: "subject-a", Organization: "org-a"},
				"b": {Provider: "claude", CredentialID: "b", Subject: "subject-b", Organization: "org-b"},
			}}
			for _, id := range []string{"a", "b"} {
				if _, err := manager.Register(ctx, &coreauth.Auth{ID: id, Provider: "claude", Metadata: map[string]any{
					"access_token": "sk-ant-oat-" + id, "account_uuid": "subject-" + id, "organization_uuid": "org-" + id,
				}}); err != nil {
					t.Fatal(err)
				}
			}
			g := New(manager, func() *config.SDKConfig { return cfg })
			requests, launches := 0, 0
			g.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
				requests++
				if r.Header.Get("Authorization") != "Bearer sk-ant-oat-b" {
					t.Fatal("request used a different account")
				}
				var body string
				switch r.URL.String() {
				case claudeauth.ProfileURL:
					if tc.revokeAtAuth {
						delete(grants[1].Accounts, "b")
					}
					body = `{"account":{"uuid":"subject-b"},"organization":{"uuid":"org-b"}}`
				case cloudSessionsURL:
					launches++
					raw, err := io.ReadAll(r.Body)
					doc := ojson.ParseBytes(raw)
					source := doc.Get("config.sources.0")
					if err != nil || r.Method != http.MethodPost || r.Header.Get("X-Organization-UUID") != "org-b" ||
						source.Get("type").String() != "git_repository" || source.Get("url").String() != "https://github.com/"+tc.repository ||
						source.Get("revision").String() != tc.revision || doc.Get("config.sources.1").Exists() ||
						len(doc.Get("config.outcomes").Array()) != 0 || doc.Get("session_context").Exists() {
						t.Fatal("wrong repository launch payload")
					}
					body = `{"session":{"id":"cse_created","title":"Fixture","worker_jwt":"hidden"}}`
				default:
					t.Fatal("unexpected provider route")
				}
				return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
			})
			tools := g.tools(ctx, "repository")
			if len(tools) != 1 || len(g.tools(ctx, "ordinary")) != 1 {
				t.Fatal("the scoped clients did not discover exactly their own tools")
			}
			args := map[string]json.RawMessage{
				"environment_id": json.RawMessage(`"env_fixture"`), "title": json.RawMessage(`"Fixture"`),
				"text": json.RawMessage(`"Read the fixture"`), "repository": mustMarshalRaw(t, tc.repository),
			}
			if tc.revision != "" {
				args["revision"] = mustMarshalRaw(t, tc.revision)
			}
			if _, err := g.invoke(ctx, "ordinary", tools[0], args); err == nil || requests != 0 {
				t.Fatal("ordinary launch grant reached a repository operation")
			}
			result, err := g.invoke(ctx, "repository", tools[0], args)
			if tc.wantLaunches == 1 {
				if err != nil || ojson.GetBytes(result, "structuredContent.id").String() != "cse_created" || strings.Contains(string(result), "hidden") {
					t.Fatalf("expected a redacted session receipt, got %v", err)
				}
			} else if err == nil {
				t.Fatal("disallowed launch succeeded")
			}
			if launches != tc.wantLaunches {
				t.Fatalf("unexpected launches: %d", launches)
			}
		})
	}
}

func mustMarshalRaw(t *testing.T, value string) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
