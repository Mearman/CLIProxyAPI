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

const ultrareviewHookOutput = "{\"async\":true}\n" +
	`<remote-review-progress>{"stage":"finding","bugs_found":2,"bugs_verified":0,"bugs_refuted":0}</remote-review-progress>` + "\n" +
	`<remote-review-progress>{"stage":"synthesizing","bugs_found":2,"bugs_verified":1,"bugs_refuted":1}</remote-review-progress>` + "\n" +
	`<remote-review>[{"file_path":"a.py","severity":"normal","pr_comment":"Off by one","reasoning":"why","start_line":3,"end_line":4}]</remote-review>`

// hookEvents wraps hook output in the provider's session event list.
func hookEvents(t *testing.T, hasMore bool, outputs ...string) string {
	t.Helper()
	data := make([]map[string]string, 0, len(outputs))
	for _, output := range outputs {
		data = append(data, map[string]string{"stdout": output})
	}
	raw, err := json.Marshal(map[string]any{"data": data, "has_more": hasMore})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestClaudeCloudUltrareviewGrants(t *testing.T) {
	for _, tc := range []struct {
		name, quota  string
		repository   string
		pr           string
		wantLaunches int
	}{
		{name: "free review", quota: `{"reviews_used":0,"reviews_limit":3,"reviews_remaining":3,"is_overage":false}`, repository: "octo/repo", pr: "7", wantLaunches: 1},
		{name: "none left", quota: `{"reviews_used":3,"reviews_limit":3,"reviews_remaining":0,"is_overage":false}`, repository: "octo/repo", pr: "7"},
		{name: "overage", quota: `{"reviews_used":0,"reviews_limit":0,"reviews_remaining":0,"is_overage":true}`, repository: "octo/repo", pr: "7"},
		{name: "overage with remaining count", quota: `{"reviews_remaining":2,"is_overage":true}`, repository: "octo/repo", pr: "7"},
		{name: "bad repository", quota: `{"reviews_remaining":3,"is_overage":false}`, repository: "../x", pr: "7"},
		{name: "bad pull request", quota: `{"reviews_remaining":3,"is_overage":false}`, repository: "octo/repo", pr: "0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			manager := coreauth.NewManager(nil, nil, nil)
			grants := []config.OAuthCapabilityGrant{
				{ClientKey: "launcher", Accounts: map[string][]string{"b": {cloudUltrareviewLaunchCapability}}},
				{ClientKey: "ordinary", Accounts: map[string][]string{"b": {"claude.cloud.sessions.create"}}},
			}
			cfg := &config.SDKConfig{OAuthCapabilityGrants: &grants, OAuthCapabilityAccounts: map[string]config.OAuthCapabilityAccount{
				"b": {Provider: "claude", CredentialID: "b", Subject: "subject-b", Organization: "org-b"},
			}}
			if _, err := manager.Register(ctx, &coreauth.Auth{ID: "b", Provider: "claude", Metadata: map[string]any{
				"access_token": "sk-ant-oat-b", "account_uuid": "subject-b", "organization_uuid": "org-b",
			}}); err != nil {
				t.Fatal(err)
			}
			g := New(manager, func() *config.SDKConfig { return cfg })
			requests, launches := 0, 0
			g.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
				requests++
				if r.Header.Get("Authorization") != "Bearer sk-ant-oat-b" {
					t.Fatal("request used a different account")
				}
				body := ""
				switch r.URL.String() {
				case claudeauth.ProfileURL:
					body = `{"account":{"uuid":"subject-b"},"organization":{"uuid":"org-b"}}`
				case cloudUltrareviewQuotaURL:
					body = tc.quota
				case cloudUltrareviewSessionsURL:
					launches++
					raw, err := io.ReadAll(r.Body)
					doc := ojson.ParseBytes(raw)
					env := doc.Get("session_context.environment_variables")
					if err != nil || r.Method != http.MethodPost || r.Header.Get("X-Organization-UUID") != "org-b" ||
						doc.Get("environment_id").String() != cloudUltrareviewEnvironment || doc.Get("tags.0").String() != "ultrareview" ||
						doc.Get("session_context.sources.0.url").String() != "https://github.com/octo/repo" ||
						doc.Get("session_context.sources.0.revision").String() != "refs/pull/7/head" ||
						env.Get("BUGHUNTER_PR_NUMBER").String() != "7" || env.Get("BUGHUNTER_REPOSITORY").String() != "octo/repo" ||
						env.Get("BUGHUNTER_DRY_RUN").String() != "1" {
						t.Fatal("wrong ultrareview launch payload")
					}
					body = `{"id":"session_review","title":"ultrareview: octo/repo#7","origin":"ccr_review","worker_jwt":"hidden"}`
				default:
					t.Fatal("unexpected provider route")
				}
				return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
			})
			tools := g.tools(ctx, "launcher")
			if len(tools) != 1 || len(g.tools(ctx, "ordinary")) != 1 {
				t.Fatal("the scoped clients did not discover exactly their own tools")
			}
			args := map[string]json.RawMessage{"repository": mustMarshalRaw(t, tc.repository), "pr_number": json.RawMessage(tc.pr)}
			if _, err := g.invoke(ctx, "ordinary", tools[0], args); err == nil || requests != 0 {
				t.Fatal("ordinary launch grant reached an ultrareview")
			}
			result, err := g.invoke(ctx, "launcher", tools[0], args)
			if tc.wantLaunches == 1 {
				if err != nil || ojson.GetBytes(result, "structuredContent.id").String() != "session_review" || strings.Contains(string(result), "hidden") {
					t.Fatalf("expected a redacted session receipt, got %v", err)
				}
			} else if err == nil {
				t.Fatal("disallowed ultrareview launched")
			}
			if launches != tc.wantLaunches {
				t.Fatalf("unexpected launches: %d", launches)
			}
		})
	}
}

func TestClaudeCloudUltrareviewResult(t *testing.T) {
	for _, tc := range []struct {
		name, events string
		wantComplete bool
		wantErr      bool
	}{
		{name: "finished", events: hookEvents(t, false, ultrareviewHookOutput), wantComplete: true},
		{name: "in progress", events: hookEvents(t, false, `<remote-review-progress>{"stage":"finding","bugs_found":1}</remote-review-progress>`, "")},
		{name: "paged", events: hookEvents(t, true), wantErr: true},
		{name: "malformed findings", events: hookEvents(t, false, "<remote-review>{}</remote-review>"), wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			manager := coreauth.NewManager(nil, nil, nil)
			grants := []config.OAuthCapabilityGrant{{ClientKey: "reader", Accounts: map[string][]string{"b": {cloudUltrareviewReadCapability}}}}
			cfg := &config.SDKConfig{OAuthCapabilityGrants: &grants, OAuthCapabilityAccounts: map[string]config.OAuthCapabilityAccount{
				"b": {Provider: "claude", CredentialID: "b", Subject: "subject-b", Organization: "org-b"},
			}}
			if _, err := manager.Register(ctx, &coreauth.Auth{ID: "b", Provider: "claude", Metadata: map[string]any{
				"access_token": "sk-ant-oat-b", "account_uuid": "subject-b", "organization_uuid": "org-b",
			}}); err != nil {
				t.Fatal(err)
			}
			g := New(manager, func() *config.SDKConfig { return cfg })
			g.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
				body := `{"account":{"uuid":"subject-b"},"organization":{"uuid":"org-b"}}`
				if r.URL.String() != claudeauth.ProfileURL {
					if r.Method != http.MethodGet || !strings.HasPrefix(r.URL.String(), cloudUltrareviewSessionsURL+"/session_review/events") {
						t.Fatal("wrong ultrareview result route")
					}
					body = tc.events
				}
				return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
			})
			tools := g.tools(ctx, "reader")
			if len(tools) != 1 {
				t.Fatal("the reader did not discover exactly the result tool")
			}
			result, err := g.invoke(ctx, "reader", tools[0], map[string]json.RawMessage{"session_id": json.RawMessage(`"session_review"`)})
			if tc.wantErr {
				if err == nil {
					t.Fatal("unusable provider response was accepted")
				}
				return
			}
			receipt := ojson.GetBytes(result, "structuredContent")
			if err != nil || receipt.Get("complete").Bool() != tc.wantComplete {
				t.Fatalf("unexpected result %v: %s", err, receipt.Raw)
			}
			if tc.wantComplete && (receipt.Get("findings.0.file_path").String() != "a.py" || receipt.Get("findings.0.start_line").Int() != 3 ||
				receipt.Get("progress.stage").String() != "synthesizing" || receipt.Get("progress.bugs_refuted").Int() != 1) {
				t.Fatalf("findings or the latest progress were not projected: %s", receipt.Raw)
			}
			if !tc.wantComplete && receipt.Get("progress.bugs_found").Int() != 1 {
				t.Fatalf("progress was not projected: %s", receipt.Raw)
			}
		})
	}
}
