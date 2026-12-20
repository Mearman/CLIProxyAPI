package claudeconnectors

import (
	"bytes"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/MoeForge/moego/ojson"
	claudeauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth/claude"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestCloudBundleMultipartLaunch(t *testing.T) {
	ctx := t.Context()
	manager := coreauth.NewManager(nil, nil, nil)
	grants := []config.OAuthCapabilityGrant{
		{ClientKey: "first", Accounts: map[string][]string{"a": {cloudBundleCapability}}},
		{ClientKey: "both", Accounts: map[string][]string{"a": {cloudBundleCapability}, "b": {cloudBundleCapability}}},
	}
	cfg := &config.SDKConfig{OAuthCapabilityGrants: &grants, OAuthCapabilityAccounts: map[string]config.OAuthCapabilityAccount{}}
	for _, alias := range []string{"a", "b"} {
		subject, organization := "subject-"+alias, "org-"+alias
		if _, err := manager.Register(ctx, &coreauth.Auth{ID: alias, Provider: "claude", Metadata: map[string]any{
			"access_token": "sk-ant-oat-" + alias, "account_uuid": subject, "organization_uuid": organization,
		}}); err != nil {
			t.Fatal(err)
		}
		cfg.OAuthCapabilityAccounts[alias] = config.OAuthCapabilityAccount{
			Provider: "claude", CredentialID: alias, Subject: subject, Organization: organization,
		}
	}
	g := New(manager, func() *config.SDKConfig { return cfg })
	bundle := "# v2 git bundle\n" + strings.Repeat("fixture", 96<<10)
	meta := `{"environment_id":"env_fixture","title":"Bundled task","text":"Read the repository"}`
	requests := 0
	g.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		requests++
		if r.Header.Get("Authorization") != "Bearer sk-ant-oat-b" {
			t.Fatal("request did not use the selected account")
		}
		var response string
		switch r.URL.String() {
		case claudeauth.ProfileURL:
			response = `{"account":{"uuid":"subject-b"},"organization":{"uuid":"org-b"}}`
		case cloudPolicyURL:
			response = `{"compliance_taints":[],"restrictions":{}}`
		case cloudEnvironmentsURL + "/env_fixture":
			response = `{"id":"env_fixture","scope":"account","config":{"type":"cloud"}}`
		case cloudFilesURL:
			raw, err := io.ReadAll(r.Body)
			if err != nil || r.ContentLength != int64(len(raw)) {
				t.Fatal("upstream multipart length did not match its body")
			}
			r.Body = io.NopCloser(bytes.NewReader(raw))
			if err := r.ParseMultipartForm(1 << 20); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = r.MultipartForm.RemoveAll() }()
			data, header, err := r.FormFile("file")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = data.Close() }()
			uploaded, err := io.ReadAll(data)
			if err != nil || string(uploaded) != bundle || header.Filename != cloudBundleFilename ||
				r.Header.Get("X-Organization-UUID") != "org-b" {
				t.Fatal("upstream did not receive the exact bundle under the selected account")
			}
			response = fmt.Sprintf(`{"id":"file_seed","filename":"_source_seed.bundle","mime_type":"application/octet-stream","size_bytes":%d,"expires_at":"2026-12-20T21:00:00Z"}`, len(bundle))
		case cloudSessionsURL:
			raw, err := io.ReadAll(r.Body)
			if err != nil || ojson.GetBytes(raw, "config.seed_bundle_file_id").String() != "file_seed" ||
				ojson.GetBytes(raw, "title").String() != "Bundled task" {
				t.Fatal("launch did not use the supplied metadata and uploaded file")
			}
			response = `{"session":{"id":"cse_created","worker_jwt":"hidden"}}`
		default:
			t.Fatal("unexpected provider route")
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(response))}, nil
	})

	for _, tc := range []struct {
		name, key, alias, metadata, data string
		tooLarge                         bool
		want                             int
	}{
		{name: "ungranted account", key: "first", alias: "b", want: http.StatusForbidden},
		{name: "ambiguous account", key: "both", want: http.StatusForbidden},
		{name: "oversized request", key: "both", alias: "b", tooLarge: true, want: http.StatusRequestEntityTooLarge},
		{name: "foreign file reference", key: "both", alias: "b", metadata: `{"seed_bundle_file_id":"file_foreign"}`, data: bundle, want: http.StatusBadRequest},
		{name: "bad bundle header", key: "both", alias: "b", metadata: meta, data: "not a Git bundle", want: http.StatusBadRequest},
		{name: "large bundle", key: "both", alias: "b", metadata: meta, data: bundle, want: http.StatusCreated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requests = 0
			var body bytes.Buffer
			form := multipart.NewWriter(&body)
			if err := form.WriteField("launch", tc.metadata); err != nil {
				t.Fatal(err)
			}
			part, err := form.CreateFormFile("bundle", "caller-selected-name")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(part, tc.data); err != nil {
				t.Fatal(err)
			}
			if err := form.Close(); err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, CloudBundlePath, &body)
			req.Header.Set("Content-Type", form.FormDataContentType())
			req.Header.Set("X-CLIProxy-Account", tc.alias)
			if tc.tooLarge {
				req.ContentLength = maxCloudLaunchRequest + 1
			}
			rec := httptest.NewRecorder()
			g.ServeCloudBundle(rec, req, tc.key)
			if rec.Code != tc.want {
				t.Fatalf("request returned %d, want %d", rec.Code, tc.want)
			}
			if tc.want != http.StatusCreated {
				if requests != 0 {
					t.Fatal("rejected request reached the provider")
				}
				return
			}
			result := rec.Body.String()
			if requests != 5 || ojson.Get(result, "id").String() != "cse_created" ||
				strings.Contains(result, "hidden") || strings.Contains(result, "file_seed") {
				t.Fatal("successful request did not return a redacted session receipt")
			}
		})
	}
}
