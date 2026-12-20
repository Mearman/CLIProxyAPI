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
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestArtifactFilePublishUsesGrantedAccount(t *testing.T) {
	ctx := t.Context()
	manager := coreauth.NewManager(nil, nil, nil)
	accounts := make(map[string]config.OAuthCapabilityAccount)
	for _, id := range []string{"a", "b"} {
		if _, err := manager.Register(ctx, &coreauth.Auth{ID: id, Provider: "claude", Metadata: map[string]any{
			"access_token": "sk-ant-oat-" + id, "account_uuid": id, "organization_uuid": "org",
		}}); err != nil {
			t.Fatal(err)
		}
		accounts[id] = config.OAuthCapabilityAccount{Provider: "claude", CredentialID: id, Subject: id, Organization: "org"}
	}
	grants := []config.OAuthCapabilityGrant{
		{ClientKey: "operator", Accounts: map[string][]string{"a": {artifactFilesCreateCapability}, "b": {artifactFilesUpdateCapability}}},
		{ClientKey: "creator", Accounts: map[string][]string{"b": {artifactFilesCreateCapability}}},
	}
	cfg := &config.SDKConfig{OAuthCapabilityAccounts: accounts, OAuthCapabilityGrants: &grants}
	gateway := New(manager, func() *config.SDKConfig { return cfg })
	var steps []string
	uploadStart := artifactsURL + "/upload/"
	uploadURL := uploadStart + "provider-ticket"
	revokeDuringUpload := false
	reuseUploadedFile := false
	gateway.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		status := http.StatusOK
		var body string
		switch {
		case r.URL.String() == uploadURL:
			if r.Method != http.MethodPut || r.Header.Get("X-Upload-Token") != "opaque-provider-ticket" ||
				r.Header.Get("Authorization") != "" || string(raw) != "test" {
				t.Fatal("staging did not use just the provider upload ticket and decoded bytes")
			}
			steps = append(steps, "upload")
			if revokeDuringUpload {
				delete(grants[0].Accounts, "b")
			}
		case r.URL.String() == artifactsURL:
			args := ojson.GetBytes(raw, "params.arguments")
			switch r.Header.Get("Mcp-Method") {
			case "initialize":
				body = `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`
			case "notifications/initialized":
				status = http.StatusAccepted
			case "tools/list":
				body = `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"authorize_upload","inputSchema":{"type":"object"}},{"name":"publish_files","inputSchema":{"type":"object"}},{"name":"copy_file","inputSchema":{"type":"object"}},{"name":"upload_asset","inputSchema":{"type":"object"}},{"name":"declare_capabilities","inputSchema":{"type":"object"}}]}}`
			case "tools/call":
				if r.Header.Get("Authorization") != "Bearer sk-ant-oat-b" {
					t.Fatal("staging or publication used the wrong account's bearer")
				}
				switch r.Header.Get("Mcp-Name") {
				case "authorize_upload":
					steps = append(steps, "authorize")
					if args.Get("slug").String() != "fixture" || args.Get("files.0.name").String() != "styles/site.css" ||
						args.Get("files.0.size").Int() != 4 || args.Get("files.0.base64").Exists() {
						t.Fatal("file manifest did not match the requested patch")
					}
					digest := args.Get("files.0.sha256").String()
					if reuseUploadedFile {
						body = fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"arguments":{"slug":"fixture"},"files":[{"sha256":%q,"uri":"artifact-file://fixture/payload"}]}}}`, digest)
					} else {
						body = fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"arguments":{"slug":"fixture"},"files":[{"sha256":%q,"uri":"artifact-file://fixture/payload","upload":{"method":"PUT","url":%q,"headers":{"X-Upload-Token":"opaque-provider-ticket"}}}]}}}`, digest, uploadURL)
					}
				case artifactPublishFilesTool:
					steps = append(steps, "publish")
					if args.Get("slug").String() != "fixture" || args.Get("base_version").String() != "v1" ||
						args.Get("files.0.uri").String() != "artifact-file://fixture/payload" ||
						args.Get("files.0.as").String() != "styles/site.css" || args.Get("files.0.path").Exists() {
						t.Fatal("publication did not preserve the requested version and staged file")
					}
					body = `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"saved"}]}}`
				default:
					t.Fatal("unexpected Artifact operation")
				}
			}
		default:
			t.Fatalf("unexpected provider destination %s", r.URL)
		}
		return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	var update target
	entries := gateway.tools(ctx, "operator")
	for _, entry := range entries {
		if entry.upstreamName == artifactPublishFilesTool {
			update = entry
		}
	}
	if len(entries) != 2 || update.alias != "b" {
		t.Fatal("file scopes did not isolate the available operations and identities")
	}
	if entries := gateway.tools(ctx, "creator"); len(entries) != 1 || entries[0].upstreamName != artifactCreateFilesTool {
		t.Fatal("creation grant exposed file updates or the internal upload authorization tool")
	}
	input := map[string]json.RawMessage{
		"slug": json.RawMessage(`"fixture"`), "base_version": json.RawMessage(`"v1"`),
		"files": json.RawMessage(`[{"path":"styles/site.css","base64":"dGVzdA=="}]`),
	}
	if _, err := gateway.invoke(ctx, "creator", update, input); err == nil || len(steps) != 0 {
		t.Fatal("creation grant authorized an update")
	}
	if _, err := gateway.invoke(ctx, "operator", update, input); err != nil || !slices.Equal(steps, []string{"authorize", "upload", "publish"}) {
		t.Fatalf("unexpected file publish sequence: %v, %v", steps, err)
	}
	steps = nil
	reuseUploadedFile = true
	if _, err := gateway.invoke(ctx, "operator", update, input); err != nil || !slices.Equal(steps, []string{"authorize", "publish"}) {
		t.Fatalf("previously staged bytes were not reused: %v, %v", steps, err)
	}
	steps = nil
	reuseUploadedFile = false
	revokeDuringUpload = true
	if _, err := gateway.invoke(ctx, "operator", update, input); err == nil || !slices.Equal(steps, []string{"authorize", "upload"}) {
		t.Fatalf("revoked grant reached publication: %v, %v", steps, err)
	}
}

func TestArtifactFilePublishRejectsUntrustedUploadAndFileReferences(t *testing.T) {
	for _, payload := range []string{
		`[{"path":"../private","text":"data"}]`,
		`[{"path":"styles\\private","text":"data"}]`,
		`[{"path":"index.html","uri":"artifact-file://fixture/payload"}]`,
		`[{"path":"index.html","text":"data","base64":"ZGF0YQ=="}]`,
		`[{"path":"index.html","text":null}]`,
	} {
		if _, err := decodeArtifactFiles(json.RawMessage(payload), false); err == nil {
			t.Fatalf("accepted invalid file payload %s", payload)
		}
	}
	for _, base := range []string{
		"https://example.com/api/artifacts/mcp/upload/id",
		"https://api.anthropic.com/api/artifacts/mcp/upload/../private",
		"https://api.anthropic.com/api/artifacts/mcp/upload/%2Fprivate",
		"https://api.anthropic.com/api/artifacts/mcp/upload/id?next=elsewhere",
		"http://api.anthropic.com/api/artifacts/mcp/upload/id",
	} {
		raw := fmt.Sprintf(`{"sha256":"digest","uri":"artifact-file://fixture/payload","upload":{
			"method":"PUT","url":%q,"headers":{"X-Upload-Token":"ticket"}
		}}`, base)
		if _, err := parseArtifactUpload(ojson.Parse(raw), artifactFile{digest: "digest"}, "fixture"); err == nil {
			t.Fatalf("accepted invalid upload endpoint %s", base)
		}
	}
}

func TestArtifactAssetAndDeclarationArgumentBoundaries(t *testing.T) {
	for _, test := range []struct {
		name string
		wire string
	}{
		{"declare_capabilities", `{"slug":"target","base_version":"v1","capabilities":{"assets":{}}}`},
		{artifactUploadAssetsTool, `{"slug":"target","files":[{"name":"file.txt","text":"hello","origin":"person"}]}`},
	} {
		var input map[string]json.RawMessage
		if err := json.Unmarshal([]byte(test.wire), &input); err != nil {
			t.Fatal(err)
		}
		if test.name == artifactUploadAssetsTool {
			if _, files, err := artifactAssetUploadArgs(input); err != nil || len(files) != 1 || files[0].origin != "person" {
				t.Fatalf("ordinary asset upload failed: %v", err)
			}
			input["files"] = json.RawMessage(`[{"name":"file.txt","uri":"artifact-file://other/file.txt"}]`)
			if _, _, err := artifactAssetUploadArgs(input); err == nil {
				t.Fatal("the asset tool accepted a client-supplied staged file URI")
			}
			continue
		}
		if err := validateArtifactCall(test.name, input); err != nil {
			t.Fatalf("ordinary %s failed: %v", test.name, err)
		}
		input["shared_live"] = json.RawMessage(`"external"`)
		if err := validateArtifactCall(test.name, input); err == nil {
			t.Fatalf("%s accepted an invalid sharing scope", test.name)
		}
		delete(input, "shared_live")
		input["capabilities"] = json.RawMessage(`null`)
		if err := validateArtifactCall(test.name, input); err == nil {
			t.Fatalf("%s accepted an invalid payload", test.name)
		}
	}
}
