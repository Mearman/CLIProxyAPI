package claudeconnectors

import (
	"crypto/sha256"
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

func TestArtifactImportBindsSourceAndDestinationAccounts(t *testing.T) {
	ctx := t.Context()
	manager := coreauth.NewManager(nil, nil, nil)
	accounts := make(map[string]config.OAuthCapabilityAccount)
	for _, alias := range []string{"source", "destination"} {
		_, err := manager.Register(ctx, &coreauth.Auth{ID: alias, Provider: "claude", Metadata: map[string]any{
			"access_token": "sk-ant-oat-" + alias, "account_uuid": alias, "organization_uuid": "org",
		}})
		if err != nil {
			t.Fatal(err)
		}
		accounts[alias] = config.OAuthCapabilityAccount{Provider: "claude", CredentialID: alias, Subject: alias, Organization: "org"}
	}
	grants := []config.OAuthCapabilityGrant{
		{ClientKey: "operator", Accounts: map[string][]string{"source": {"claude.artifacts.read"}, "destination": {artifactImportCapability}}},
		{ClientKey: "destination-only", Accounts: map[string][]string{"destination": {artifactImportCapability}}},
		{ClientKey: "normal-editor", Accounts: map[string][]string{"source": {"claude.artifacts.read"}, "destination": {artifactFilesUpdateCapability}}},
	}
	cfg := &config.SDKConfig{OAuthCapabilityAccounts: accounts, OAuthCapabilityGrants: &grants}
	gateway := New(manager, func() *config.SDKConfig { return cfg })
	const data = "<h1>test</h1>"
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(data)))
	var steps []string
	var sharedDestination, staleSource, corruptSource, revokeSource, legacySource bool
	gateway.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		reply := func(status int, body string) *http.Response {
			return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
		}
		if r.URL.String() == "https://api.anthropic.com/api/artifacts/mcp/upload/destination-ticket" {
			if r.Method != http.MethodPut || r.Header.Get("Authorization") != "" || r.Header.Get("X-Upload-Token") != "opaque" || string(raw) != data {
				t.Fatal("unexpected bytes or credentials reached the staged upload")
			}
			steps = append(steps, "upload")
			if revokeSource {
				delete(grants[0].Accounts, "source")
			}
			return reply(http.StatusNoContent, ""), nil
		}
		if r.URL.String() != artifactsURL {
			t.Fatal("unexpected Artifact import upstream")
		}
		var result any
		switch r.Header.Get("Mcp-Method") {
		case "initialize":
			result = map[string]string{"protocolVersion": "2025-06-18"}
		case "notifications/initialized":
			return reply(http.StatusAccepted, ""), nil
		case "tools/list":
			result = map[string]any{"tools": []tool{
				{Name: "authorize_upload", InputSchema: json.RawMessage(`{"type":"object"}`)},
				{Name: "publish_files", InputSchema: json.RawMessage(`{"type":"object"}`)},
				{Name: "read_file", InputSchema: json.RawMessage(`{"type":"object"}`)},
			}}
		case "tools/call":
			name := r.Header.Get("Mcp-Name")
			args := ojson.GetBytes(raw, "params.arguments")
			wantAccount, slug := "destination", "dest-slug"
			if name == "read_file" {
				wantAccount, slug = "source", "src-slug"
			}
			if r.Header.Get("Authorization") != "Bearer sk-ant-oat-"+wantAccount || args.Get("slug").String() != slug {
				t.Fatalf("Artifact %s reached the wrong account or slug", name)
			}
			steps = append(steps, name)
			switch name {
			case "get_artifact":
				audience := "owner"
				if sharedDestination {
					audience = "public"
				}
				result = artifactImportTestResult(fmt.Sprintf(`{"slug":"dest-slug","version":"dest-v1","folder_audience":"owner","read":%q}`, audience))
			case "read_file":
				if args.Get("paths.0").String() != "index.html" || len(args.Get("paths").Array()) != 1 {
					t.Fatal("unexpected source read arguments")
				}
				version, content := "src-v1", data
				if staleSource {
					version = "src-v2"
				}
				if corruptSource {
					content = "tampered"
				}
				metadata := fmt.Sprintf(`{"slug":"src-slug","version":%q,"owned_by_user":true,"files":[{"path":"index.html","uri":"artifact://src-slug/index.html","size":%d,"sha256":%q}]}`, version, len(data), digest)
				if legacySource {
					doc := ojson.NewDocString(metadata)
					if err := doc.Delete("files.0.sha256"); err != nil {
						t.Fatal(err)
					}
					metadata = doc.String()
				}
				result = artifactImportTestResult(metadata, map[string]any{
					"type": "resource", "resource": map[string]string{"uri": "artifact://src-slug/index.html", "text": content},
				})
			case "authorize_upload":
				if args.Get("files.0.name").String() != "pages/copied.html" ||
					args.Get("files.0.sha256").String() != digest || args.Get("files.0.size").Int() != int64(len(data)) {
					t.Fatal("incorrect destination file manifest")
				}
				result = json.RawMessage(fmt.Sprintf(`{"structuredContent":{"arguments":{"slug":"dest-slug"},"files":[{"sha256":%q,"uri":"artifact-file://dest-slug/payload","upload":{"method":"PUT","url":"https://api.anthropic.com/api/artifacts/mcp/upload/destination-ticket","headers":{"X-Upload-Token":"opaque"}}}]}}`, digest))
			case "publish_files":
				if args.Get("base_version").String() != "dest-v1" || args.Get("mode").String() != "patch" ||
					args.Get("files.0.as").String() != "pages/copied.html" || args.Get("shared_live").Exists() {
					t.Fatal("unexpected destination publication")
				}
				result = artifactImportTestResult(`{"slug":"dest-slug","version":"dest-v2","appliedOver":"dest-v1","folder_audience":"owner","read":"owner"}`)
			default:
				t.Fatal("unexpected Artifact import operation")
			}
		default:
			t.Fatal("unexpected MCP request")
		}
		response, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "result": result})
		if err != nil {
			return nil, err
		}
		return reply(http.StatusOK, string(response)), nil
	})
	var entry target
	for _, candidate := range gateway.tools(ctx, "operator") {
		if candidate.upstreamName == artifactImportTool && candidate.alias == "destination" {
			entry = candidate
		}
	}
	if entry.Name == "" {
		t.Fatal("provider catalog did not expose the granted destination import")
	}
	input := map[string]json.RawMessage{
		"from_account": json.RawMessage(`"source"`), "from_slug": json.RawMessage(`"src-slug"`), "from_version": json.RawMessage(`"src-v1"`),
		"slug": json.RawMessage(`"dest-slug"`), "base_version": json.RawMessage(`"dest-v1"`),
		"files": json.RawMessage(`[{"from_path":"index.html","as":"pages/copied.html"}]`),
	}
	for _, key := range []string{"destination-only", "normal-editor"} {
		for _, exposed := range gateway.tools(ctx, key) {
			if exposed.upstreamName == artifactImportTool {
				t.Fatal("discovered Artifact import without both scoped grants")
			}
		}
		if _, err := gateway.invoke(ctx, key, entry, input); err == nil || len(steps) != 0 {
			t.Fatal("import reached upstream without both scoped permissions")
		}
	}
	sharedDestination = true
	if _, err := gateway.invoke(ctx, "operator", entry, input); err == nil || !slices.Equal(steps, []string{"get_artifact"}) {
		t.Fatal("shared destination allowed a source read or a write")
	}
	sharedDestination = false
	for _, fault := range []*bool{&staleSource, &corruptSource} {
		steps = nil
		*fault = true
		if _, err := gateway.invoke(ctx, "operator", entry, input); err == nil || !slices.Equal(steps, []string{"get_artifact", "read_file"}) {
			t.Fatal("stale or corrupt source reached staging")
		}
		*fault = false
	}
	steps = nil
	result, err := gateway.invoke(ctx, "operator", entry, input)
	if err != nil || ojson.GetBytes(result, "structuredContent.version").String() != "dest-v2" ||
		!slices.Equal(steps, []string{"get_artifact", "read_file", "authorize_upload", "upload", "publish_files"}) ||
		strings.Contains(string(result), data) {
		t.Fatalf("cross-account import returned an unexpected receipt or call sequence: %v", err)
	}
	steps = nil
	legacySource = true
	if result, err := gateway.invoke(ctx, "operator", entry, input); err != nil ||
		ojson.GetBytes(result, "structuredContent.copied_files").Int() != 1 ||
		!slices.Equal(steps, []string{"get_artifact", "read_file", "authorize_upload", "upload", "publish_files"}) {
		t.Fatalf("older source format did not stage bytes with a calculated destination checksum: %v", err)
	}
	legacySource = false
	steps = nil
	revokeSource = true
	if _, err := gateway.invoke(ctx, "operator", entry, input); err == nil ||
		!slices.Equal(steps, []string{"get_artifact", "read_file", "authorize_upload", "upload"}) {
		t.Fatal("source grant revocation did not prevent publication")
	}
}

func artifactImportTestResult(metadata string, resources ...map[string]any) map[string]any {
	content := append([]map[string]any{{"type": "text", "text": metadata}}, resources...)
	return map[string]any{"content": content}
}
