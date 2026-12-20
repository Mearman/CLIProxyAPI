package claudeconnectors

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	claudeauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth/claude"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestClaudeCloudBundleGrant(t *testing.T) {
	const bundle = "# v2 git bundle\nfixture"
	const allowed = `{"compliance_taints":[],"restrictions":{}}`
	const private = `{"id":"env_fixture","scope":"account","owner_account_uuid":"subject-b","config":{"type":"cloud"}}`
	for _, tc := range []struct {
		name, policy, environment string
		revokeAtUpload            bool
		wantUploads, wantLaunches int
	}{
		{name: "allowed", policy: allowed, environment: private, wantUploads: 1, wantLaunches: 1},
		{name: "HIPAA", policy: `{"compliance_taints":["hipaa"],"restrictions":{}}`},
		{name: "remote sessions disabled", policy: `{"compliance_taints":[],"restrictions":{"allow_remote_sessions":{"allowed":false}}}`},
		{name: "incomplete policy", policy: `{"restrictions":{}}`},
		{name: "shared environment", policy: allowed, environment: strings.Replace(private, "account\",", "organization\",", 1)},
		{name: "foreign environment", policy: allowed, environment: strings.Replace(private, "subject-b", "subject-a", 1)},
		{name: "revoked after upload", policy: allowed, environment: private, revokeAtUpload: true, wantUploads: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			manager := coreauth.NewManager(nil, nil, nil)
			grants := []config.OAuthCapabilityGrant{
				{ClientKey: "ordinary", Accounts: map[string][]string{"b": {"claude.cloud.sessions.create"}}},
				{ClientKey: "bundled", Accounts: map[string][]string{"b": {"claude.cloud.sessions.create_from_bundle"}}},
			}
			cfg := &config.SDKConfig{OAuthCapabilityGrants: &grants, OAuthCapabilityAccounts: map[string]config.OAuthCapabilityAccount{
				"a": {Provider: "claude", CredentialID: "a", Subject: "subject-a", Organization: "org-a"},
				"b": {Provider: "claude", CredentialID: "b", Subject: "subject-b", Organization: "org-b"},
			}}
			for _, id := range []string{"a", "b"} {
				_, err := manager.Register(ctx, &coreauth.Auth{ID: id, Provider: "claude", Metadata: map[string]any{
					"access_token": "sk-ant-oat-" + id, "account_uuid": "subject-" + id, "organization_uuid": "org-" + id,
				}})
				if err != nil {
					t.Fatal(err)
				}
			}
			g := New(manager, func() *config.SDKConfig { return cfg })
			requests, uploads, launches := 0, 0, 0
			g.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
				requests++
				if r.Header.Get("Authorization") != "Bearer sk-ant-oat-b" {
					t.Fatal("request used a different account")
				}
				var body string
				switch r.URL.String() {
				case claudeauth.ProfileURL:
					body = `{"account":{"uuid":"subject-b"},"organization":{"uuid":"org-b"}}`
				case cloudPolicyURL:
					body = tc.policy
				case cloudEnvironmentsURL + "/env_fixture":
					if tc.environment == "" {
						t.Fatal("environment requested despite policy denial")
					}
					body = tc.environment
				case cloudFilesURL:
					uploads++
					if r.Method != http.MethodPost || r.Header.Get("X-Organization-UUID") != "org-b" {
						t.Fatal("wrong upload route or account")
					}
					if err := r.ParseMultipartForm(1 << 20); err != nil {
						t.Fatal(err)
					}
					defer func() { _ = r.MultipartForm.RemoveAll() }()
					file, header, err := r.FormFile("file")
					if err != nil {
						t.Fatal(err)
					}
					defer func() { _ = file.Close() }()
					data, err := io.ReadAll(file)
					if err != nil || string(data) != bundle || header.Filename != cloudBundleFilename ||
						r.FormValue("purpose") != "user_data" || r.FormValue("expires_in_seconds") != "3600" {
						t.Fatal("wrong upload bytes or metadata")
					}
					if tc.revokeAtUpload {
						delete(grants[1].Accounts, "b")
					}
					body = fmt.Sprintf(`{"id":"file_private","filename":"_source_seed.bundle","mime_type":"application/octet-stream","size_bytes":%d,"expires_at":"2026-12-20T21:00:00Z"}`, len(bundle))
				case cloudSessionsURL:
					launches++
					raw, err := io.ReadAll(r.Body)
					doc := ojson.ParseBytes(raw)
					if err != nil || r.Method != http.MethodPost || r.Header.Get("X-Organization-UUID") != "org-b" ||
						doc.Get("session_context").Exists() || doc.Get("config.seed_bundle_file_id").String() != "file_private" ||
						doc.Get("events.0.payload.message.content.0.text").String() != "Read the fixture" {
						t.Fatal("wrong seeded launch payload")
					}
					body = `{"session":{"id":"cse_created","title":"Fixture","worker_jwt":"hidden"}}`
				default:
					t.Fatal("unexpected provider route")
				}
				return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
			})
			tools := g.tools(ctx, "bundled")
			if len(tools) != 1 || len(g.tools(ctx, "ordinary")) != 1 {
				t.Fatal("the scoped clients did not discover exactly their own tools")
			}
			encoded, _ := json.Marshal(base64.StdEncoding.EncodeToString([]byte(bundle)))
			args := map[string]json.RawMessage{
				"environment_id": json.RawMessage(`"env_fixture"`), "title": json.RawMessage(`"Fixture"`),
				"text": json.RawMessage(`"Read the fixture"`), "bundle_base64": encoded,
			}
			if _, err := g.invoke(ctx, "ordinary", tools[0], args); err == nil || requests != 0 {
				t.Fatal("ordinary launch grant reached a bundle operation")
			}
			args["seed_bundle_file_id"] = json.RawMessage(`"file_foreign"`)
			if _, err := g.invoke(ctx, "bundled", tools[0], args); err == nil || requests != 0 {
				t.Fatal("caller-supplied provider file ID reached the provider")
			}
			delete(args, "seed_bundle_file_id")
			result, err := g.invoke(ctx, "bundled", tools[0], args)
			if tc.wantLaunches == 1 {
				if err != nil || ojson.GetBytes(result, "structuredContent.id").String() != "cse_created" ||
					strings.Contains(string(result), "hidden") || strings.Contains(string(result), "file_private") {
					t.Fatalf("expected a redacted session receipt, got %v", err)
				}
			} else if err == nil {
				t.Fatal("disallowed launch succeeded")
			}
			if uploads != tc.wantUploads || launches != tc.wantLaunches {
				t.Fatalf("unexpected operations: %d uploads, %d launches", uploads, launches)
			}
		})
	}
}
