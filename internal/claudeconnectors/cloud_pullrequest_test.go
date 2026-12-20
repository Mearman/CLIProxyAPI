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

func TestClaudeCloudPullRequestGrants(t *testing.T) {
	ctx := t.Context()
	manager := coreauth.NewManager(nil, nil, nil)
	if _, err := manager.Register(ctx, &coreauth.Auth{ID: "b", Provider: "claude", Metadata: map[string]any{
		"access_token": "sk-ant-oat-b", "account_uuid": "subject-b", "organization_uuid": "org-b",
	}}); err != nil {
		t.Fatal(err)
	}
	grants := []config.OAuthCapabilityGrant{
		{ClientKey: "watcher", Accounts: map[string][]string{"b": {cloudPullRequestSubscribeCapability, cloudPullRequestUnsubscribeCapability, cloudUltrareviewPostCapability}}},
		{ClientKey: "ordinary", Accounts: map[string][]string{"b": {"claude.cloud.sessions.create", cloudUltrareviewReadCapability}}},
		{ClientKey: "subscribe-only", Accounts: map[string][]string{"b": {cloudPullRequestSubscribeCapability}}},
	}
	cfg := &config.SDKConfig{OAuthCapabilityGrants: &grants, OAuthCapabilityAccounts: map[string]config.OAuthCapabilityAccount{
		"b": {Provider: "claude", CredentialID: "b", Subject: "subject-b", Organization: "org-b"},
	}}
	g := New(manager, func() *config.SDKConfig { return cfg })
	var routes []string
	var revoke bool
	g.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		body := `{"account":{"uuid":"subject-b"},"organization":{"uuid":"org-b"}}`
		if r.URL.String() == claudeauth.ProfileURL {
			if revoke {
				delete(grants[0].Accounts, "b")
			}
		} else {
			raw, _ := io.ReadAll(r.Body)
			doc := ojson.ParseBytes(raw)
			if r.Method != http.MethodPost || r.Header.Get("X-Organization-UUID") != "org-b" || r.Header.Get("Authorization") != "Bearer sk-ant-oat-b" {
				t.Fatal("wrong provider request")
			}
			routes = append(routes, strings.TrimPrefix(r.URL.String(), cloudGitHubBaseURL))
			switch strings.TrimPrefix(r.URL.String(), cloudGitHubBaseURL) {
			case "post-review-comment":
				if doc.Get("session_id").String() != "session_review" {
					t.Fatal("wrong review session")
				}
				body = `{"already_posted":false,"comment_id":"9","comment_url":"https://github.com/o/r/pull/7#issuecomment-9","finding_count":1,"omitted_count":0,"token":"hidden"}`
			case "subscribe-pull-request", "unsubscribe-pull-request":
				if doc.Get("session_id").String() != "cse_work" || doc.Get("repo").String() != "octo/repo" || doc.Get("pr_number").Int() != 7 {
					t.Fatalf("wrong subscription payload: %s", raw)
				}
				body = `{}`
			default:
				t.Fatal("unexpected provider route")
			}
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	byOperation := func(principal string) map[cloudOperation]target {
		out := map[cloudOperation]target{}
		for _, entry := range g.tools(ctx, principal) {
			out[entry.accountTool.cloud] = entry
		}
		return out
	}
	watcher := byOperation("watcher")
	if len(watcher) != 3 || len(byOperation("ordinary")) != 2 || len(byOperation("subscribe-only")) != 1 {
		t.Fatal("grants did not produce separate tools")
	}
	subscribe := map[string]json.RawMessage{"session_id": json.RawMessage(`"session_work"`), "repository": json.RawMessage(`"octo/repo"`), "pr_number": json.RawMessage(`7`)}
	post := map[string]json.RawMessage{"session_id": json.RawMessage(`"session_review"`)}
	if _, err := g.invoke(ctx, "subscribe-only", watcher[cloudPullRequestUnsubscribe], subscribe); err == nil || len(routes) != 0 {
		t.Fatal("a subscribe grant reached the unsubscribe or post operation")
	}
	if _, err := g.invoke(ctx, "subscribe-only", watcher[cloudUltrareviewPost], post); err == nil || len(routes) != 0 {
		t.Fatal("a subscribe grant posted a review comment")
	}
	for _, bad := range []map[string]json.RawMessage{
		{"session_id": subscribe["session_id"], "repository": json.RawMessage(`"../x"`), "pr_number": subscribe["pr_number"]},
		{"session_id": subscribe["session_id"], "repository": subscribe["repository"], "pr_number": json.RawMessage(`0`)},
		{"session_id": json.RawMessage(`"not-a-session"`), "repository": subscribe["repository"], "pr_number": subscribe["pr_number"]},
	} {
		if _, err := g.invoke(ctx, "watcher", watcher[cloudPullRequestSubscribe], bad); err == nil || len(routes) != 0 {
			t.Fatal("invalid subscription arguments reached the provider")
		}
	}
	for _, identifier := range []string{"session_work", "cse_work"} {
		subscribe["session_id"] = json.RawMessage(`"` + identifier + `"`)
		for _, operation := range []cloudOperation{cloudPullRequestSubscribe, cloudPullRequestUnsubscribe} {
			raw, err := g.invoke(ctx, "watcher", watcher[operation], subscribe)
			if err != nil || ojson.GetBytes(raw, "structuredContent.subscribed").Bool() != (operation == cloudPullRequestSubscribe) {
				t.Fatalf("subscription change failed for %s: %v", identifier, err)
			}
		}
	}
	raw, err := g.invoke(ctx, "watcher", watcher[cloudUltrareviewPost], post)
	if err != nil || ojson.GetBytes(raw, "structuredContent.comment_url").String() == "" || strings.Contains(string(raw), "hidden") {
		t.Fatalf("expected a redacted comment receipt, got %v", err)
	}
	if got := strings.Join(routes, ","); got != "subscribe-pull-request,unsubscribe-pull-request,subscribe-pull-request,unsubscribe-pull-request,post-review-comment" {
		t.Fatalf("unexpected provider routes: %s", got)
	}
	revoke = true
	if _, err := g.invoke(ctx, "watcher", watcher[cloudUltrareviewPost], post); err == nil || len(routes) != 5 {
		t.Fatal("revocation during profile verification did not stop the post")
	}
}
