package claudeconnectors

import (
	"bytes"
	"crypto/sha256"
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

func TestMultipartArtifactPublication(t *testing.T) {
	manager := coreauth.NewManager(nil, nil, nil)
	cfg := &config.SDKConfig{OAuthCapabilityAccounts: map[string]config.OAuthCapabilityAccount{}}
	for _, alias := range []string{"a", "b"} {
		if _, err := manager.Register(t.Context(), &coreauth.Auth{ID: alias, Provider: "claude", Metadata: map[string]any{
			"access_token": "sk-ant-oat-" + alias, "account_uuid": "account-" + alias, "organization_uuid": "org-" + alias,
		}}); err != nil {
			t.Fatal(err)
		}
		cfg.OAuthCapabilityAccounts[alias] = config.OAuthCapabilityAccount{Provider: "claude", CredentialID: alias, Subject: "account-" + alias, Organization: "org-" + alias}
	}
	grants := []config.OAuthCapabilityGrant{
		{ClientKey: "writer", Accounts: map[string][]string{"a": {artifactFilesCreateCapability}, "b": {artifactFilesUpdateCapability}}},
		{ClientKey: "both", Accounts: map[string][]string{"a": {artifactFilesUpdateCapability}, "b": {artifactFilesUpdateCapability}}},
	}
	cfg.OAuthCapabilityGrants = &grants
	g := New(manager, func() *config.SDKConfig { return cfg })
	data := bytes.Repeat([]byte("x"), 5<<20)
	wantDigest := fmt.Sprintf("%x", sha256.Sum256(data))
	const uploadURL = "https://api.anthropic.com/api/artifacts/mcp/upload/fixture-ticket"
	requests, publications := 0, 0
	revokeAfterUpload := false
	g.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		requests++
		var response string
		status := http.StatusOK
		switch r.URL.String() {
		case claudeauth.ProfileURL:
			if r.Header.Get("Authorization") != "Bearer sk-ant-oat-b" {
				t.Fatal("profile used the wrong account")
			}
			response = `{"account":{"uuid":"account-b"},"organization":{"uuid":"org-b"}}`
		case uploadURL:
			value, err := io.ReadAll(r.Body)
			if err != nil || r.Method != http.MethodPut || r.Header.Get("Authorization") != "" ||
				r.Header.Get("X-Upload-Token") != "fixture-token" || !bytes.Equal(value, data) || r.ContentLength != int64(len(data)) {
				t.Fatal("large upload did not preserve the authorized bytes and upload contract")
			}
			if revokeAfterUpload {
				delete(grants[0].Accounts, "b")
			}
		case artifactsURL:
			if r.Header.Get("Authorization") != "Bearer sk-ant-oat-b" {
				t.Fatal("provider tool used the wrong account")
			}
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatal(err)
			}
			args := ojson.GetBytes(raw, "params.arguments")
			switch r.Header.Get("Mcp-Method") {
			case "initialize":
				response = `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`
			case "notifications/initialized":
				status = http.StatusAccepted
			case "tools/call":
				switch r.Header.Get("Mcp-Name") {
				case "authorize_upload":
					if args.Get("slug").String() != "fixture" || args.Get("files.0.name").String() != "pages/fixture.html" ||
						args.Get("files.0.size").Int() != int64(len(data)) || args.Get("files.0.sha256").String() != wantDigest {
						t.Fatal("large upload manifest did not match the supplied file")
					}
					response = fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"arguments":{"slug":"fixture"},"files":[{"sha256":%q,"uri":"artifact-file://fixture/staged","upload":{"method":"PUT","url":%q,"headers":{"X-Upload-Token":"fixture-token"}}}]}}}`, wantDigest, uploadURL)
				case "publish_files":
					publications++
					if args.Get("slug").String() != "fixture" || args.Get("base_version").String() != "v1" ||
						args.Get("files.0.as").String() != "pages/fixture.html" || args.Get("files.0.uri").String() != "artifact-file://fixture/staged" {
						t.Fatal("publication did not use the requested file and base version")
					}
					response = `{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"slug":"fixture","version":"v2"}}}`
				default:
					t.Fatal("unexpected provider tool")
				}
			default:
				t.Fatal("unexpected provider method")
			}
		default:
			t.Fatal("unexpected provider route")
		}
		return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(response))}, nil
	})
	submit := func(key, alias, operation, part string, tooLarge bool) *httptest.ResponseRecorder {
		t.Helper()
		var body bytes.Buffer
		form := multipart.NewWriter(&body)
		if err := form.WriteField("artifact", `{"slug":"fixture","base_version":"v1"}`); err != nil {
			t.Fatal(err)
		}
		writer, err := form.CreateFormFile(part, "ignored.html")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := form.Close(); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, ArtifactMultipartPath+"/"+operation, &body)
		req.Header.Set("Content-Type", form.FormDataContentType())
		req.Header.Set("X-CLIProxy-Account", alias)
		if tooLarge {
			req.ContentLength = maxArtifactMultipartBody + 1
		}
		rec := httptest.NewRecorder()
		g.ServeArtifactMultipart(rec, req, key)
		return rec
	}
	for _, test := range []struct {
		key, alias, operation, part string
		tooLarge                    bool
		want                        int
	}{
		{"writer", "a", "publish", "file.pages/fixture.html", false, 403},
		{"writer", "b", "assets", "file.fixture.html", false, 403},
		{"both", "", "publish", "file.pages/fixture.html", false, 403},
		{"writer", "b", "publish", "file../fixture.html", false, 400},
		{"writer", "b", "publish", "file.pages/fixture.html", true, 413},
	} {
		if response := submit(test.key, test.alias, test.operation, test.part, test.tooLarge); response.Code != test.want || requests != 0 {
			t.Fatalf("rejected request reached the provider or returned the wrong status: %d, want %d", response.Code, test.want)
		}
	}
	resp := submit("writer", "b", "publish", "file.pages/fixture.html", false)
	if resp.Code != http.StatusOK || ojson.Get(resp.Body.String(), "structuredContent.version").String() != "v2" || publications != 1 {
		t.Fatal("larger file publication did not complete")
	}
	revokeAfterUpload = true
	if resp := submit("writer", "b", "publish", "file.pages/fixture.html", false); resp.Code != http.StatusForbidden || publications != 1 {
		t.Fatal("revocation after upload reached publication")
	}
}
