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

func TestArtifactAssetImportChecksBothGrantsAndBytes(t *testing.T) {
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
		{ClientKey: "operator", Accounts: map[string][]string{"source": {artifactAssetReadGrant}, "destination": {artifactAssetImportCapability}}},
		{ClientKey: "destination-only", Accounts: map[string][]string{"destination": {artifactAssetImportCapability}}},
		{ClientKey: "uploader", Accounts: map[string][]string{"source": {artifactAssetReadGrant}, "destination": {artifactAssetsUploadCapability}}},
	}
	cfg := &config.SDKConfig{OAuthCapabilityAccounts: accounts, OAuthCapabilityGrants: &grants}
	gateway := New(manager, func() *config.SDKConfig { return cfg })
	const data = "line one\r\nline two\n"
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(data)))
	var operations []string
	var retiredReader, shared, corrupt, revoke bool
	gateway.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		if r.URL.String() == artifactsURL+"/upload/opaque-ticket" {
			if r.Method != http.MethodPut || r.Header.Get("Authorization") != "" || r.Header.Get("X-Upload-Token") != "ticket" || string(raw) != data {
				t.Fatal("destination staging used unexpected bytes or outbound credentials")
			}
			operations = append(operations, "put")
			if revoke {
				delete(grants[0].Accounts, "source")
			}
			return assetImportResponse(http.StatusNoContent, nil), nil
		}
		if r.URL.String() != artifactsURL {
			t.Fatal("unexpected provider endpoint")
		}
		args := ojson.GetBytes(raw, "params.arguments")
		switch r.Header.Get("Mcp-Method") {
		case "initialize":
			return assetImportResponse(http.StatusOK, map[string]string{"protocolVersion": "2025-06-18"}), nil
		case "notifications/initialized":
			return assetImportResponse(http.StatusAccepted, nil), nil
		case "tools/list":
			catalog := []tool{
				{Name: "authorize_upload", InputSchema: json.RawMessage(`{"type":"object"}`)},
				{Name: artifactUploadAssetsTool, InputSchema: json.RawMessage(`{"type":"object"}`)},
			}
			if !retiredReader {
				catalog = append(catalog, tool{Name: artifactAssetReadTool, InputSchema: json.RawMessage(`{"type":"object"}`), Annotations: json.RawMessage(`{"readOnlyHint":true}`)})
			}
			return assetImportResponse(http.StatusOK, map[string]any{"tools": catalog}), nil
		case "tools/call":
			name := r.Header.Get("Mcp-Name")
			account, slug := "destination", "dest-slug"
			if name == artifactAssetReadTool || name == "get_artifact" && args.Get("slug").String() == "src-slug" {
				account, slug = "source", "src-slug"
			}
			if r.Header.Get("Authorization") != "Bearer sk-ant-oat-"+account || args.Get("slug").String() != slug {
				t.Fatal("asset import routed a provider action outside the selected account")
			}
			operations = append(operations, account+":"+name)
			switch name {
			case "get_artifact":
				audience := "owner"
				if shared && account == "destination" {
					audience = "public"
				}
				return assetImportResponse(http.StatusOK, artifactImportTestResult(fmt.Sprintf(`{"slug":%q,"folder_audience":"owner","read":%q}`, slug, audience))), nil
			case artifactAssetReadTool:
				if args.Get("id").String() != "asset-id" || args.Get("max_bytes").Int() != maxArtifactFileBytes {
					t.Fatal("source read did not request the exact asset and byte limit")
				}
				payload := data
				if corrupt {
					payload = "corrupted"
				}
				return assetImportResponse(http.StatusOK, artifactImportTestResult(
					fmt.Sprintf(`{"opaque_id":"asset-id","sha256":%q,"size_bytes":%d}`, digest, len(data)),
					map[string]any{"type": "text", "text": "<untrusted-artifact-nonce>" + payload + "</untrusted-artifact-nonce>"},
				)), nil
			case "authorize_upload":
				if args.Get("for_tool").String() != artifactUploadAssetsTool || args.Get("files.0.name").String() != "copied.txt" ||
					args.Get("files.0.sha256").String() != digest {
					t.Fatal("destination manifest did not match the verified source bytes")
				}
				return assetImportResponse(http.StatusOK, json.RawMessage(fmt.Sprintf(
					`{"structuredContent":{"arguments":{"slug":"dest-slug"},"files":[{"sha256":%q,"uri":"artifact-file://dest-slug/staged","upload":{"method":"PUT","url":%q,"headers":{"X-Upload-Token":"ticket"}}}]}}`,
					digest, artifactsURL+"/upload/opaque-ticket",
				))), nil
			case artifactUploadAssetsTool:
				if args.Get("files.0.name").String() != "copied.txt" || args.Get("files.0.uri").String() != "artifact-file://dest-slug/staged" ||
					args.Get("shared_live").Exists() {
					t.Fatal("destination publication used the wrong file or sharing scope")
				}
				return assetImportResponse(http.StatusOK, artifactImportTestResult(fmt.Sprintf(
					`{"assets":[{"opaque_id":"copied-id","owned":true,"public":false,"sha256":%q,"size_bytes":%d}]}`, digest, len(data),
				))), nil
			}
		}
		t.Fatal("unexpected Asset import request")
		return nil, nil
	})

	var destination target
	for _, entry := range gateway.tools(ctx, "operator") {
		if entry.alias == "destination" && entry.upstreamName == artifactAssetImportTool {
			destination = entry
		}
	}
	if destination.Name == "" {
		t.Fatal("qualified import missing from discovery")
	}
	input := map[string]json.RawMessage{
		"from_account": json.RawMessage(`"source"`), "from_slug": json.RawMessage(`"src-slug"`),
		"slug": json.RawMessage(`"dest-slug"`), "assets": json.RawMessage(`[{"id":"asset-id","name":"copied.txt"}]`),
	}
	for _, principal := range []string{"destination-only", "uploader"} {
		for _, entry := range gateway.tools(ctx, principal) {
			if entry.upstreamName == artifactAssetImportTool {
				t.Fatal("import discovered without both grants")
			}
		}
		if _, err := gateway.invoke(ctx, principal, destination, input); err == nil || len(operations) != 0 {
			t.Fatal("import reached upstream without both grants")
		}
	}
	preflight := []string{"destination:get_artifact", "source:get_artifact"}
	read := append(slices.Clone(preflight), "source:read_asset")
	staged := append(slices.Clone(read), "destination:authorize_upload", "put")
	published := append(slices.Clone(staged), "destination:upload_asset")
	for _, test := range []struct {
		flag *bool
		want []string
	}{
		{&shared, preflight[:1]},
		{&retiredReader, preflight},
		{&corrupt, read},
		{&revoke, staged},
	} {
		operations = nil
		*test.flag = true
		if _, err := gateway.invoke(ctx, "operator", destination, input); err == nil || !slices.Equal(operations, test.want) {
			t.Fatalf("denied asset import calls = %v, expected %v; error = %v", operations, test.want, err)
		}
		*test.flag = false
	}
	grants[0].Accounts["source"] = []string{artifactAssetReadGrant}
	operations = nil
	result, err := gateway.invoke(ctx, "operator", destination, input)
	if err != nil || !slices.Equal(operations, published) ||
		ojson.GetBytes(result, "structuredContent.asset_ids.0").String() != "copied-id" || strings.Contains(string(result), "line one") {
		t.Fatalf("unexpected asset import receipt or call sequence: %v, %v", operations, err)
	}
}

func assetImportResponse(status int, result any) *http.Response {
	var body string
	if result != nil {
		encoded, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "result": result})
		body = string(encoded)
	}
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
}
