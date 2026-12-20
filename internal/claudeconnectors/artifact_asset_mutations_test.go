package claudeconnectors

import (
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

func TestArtifactAssetMutationsUseIndependentAccountGrants(t *testing.T) {
	ctx := t.Context()
	manager := coreauth.NewManager(nil, nil, nil)
	accounts := map[string]config.OAuthCapabilityAccount{}
	for _, id := range []string{"a", "b"} {
		if _, err := manager.Register(ctx, &coreauth.Auth{ID: id, Provider: "claude", Metadata: map[string]any{
			"account_uuid": id, "organization_uuid": "org", "access_token": "sk-ant-oat-" + id,
		}}); err != nil {
			t.Fatal(err)
		}
		accounts[id] = config.OAuthCapabilityAccount{Provider: "claude", CredentialID: id, Subject: id, Organization: "org"}
	}
	grants := []config.OAuthCapabilityGrant{
		{ClientKey: "operator", Accounts: map[string][]string{"a": {artifactAssetsCopyCapability}, "b": {artifactAssetsDeleteCapability}}},
		{ClientKey: "reader", Accounts: map[string][]string{"a": {artifactInspectCapability}, "b": {artifactInspectCapability}}},
		{ClientKey: "uploader", Accounts: map[string][]string{"b": {artifactAssetsUploadCapability}}},
	}
	cfg := &config.SDKConfig{OAuthCapabilityAccounts: accounts, OAuthCapabilityGrants: &grants}
	gateway := New(manager, func() *config.SDKConfig { return cfg })
	var steps []string
	var revokeDelete bool
	gateway.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		var status = http.StatusOK
		var body string
		switch r.Header.Get("Mcp-Method") {
		case "initialize":
			body = `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`
			if revokeDelete && r.Header.Get("Authorization") == "Bearer sk-ant-oat-b" {
				delete(grants[0].Accounts, "b")
			}
		case "notifications/initialized":
			status = http.StatusAccepted
		case "tools/list":
			body = `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"copy_asset","inputSchema":{"type":"object"}},{"name":"delete_asset","inputSchema":{"type":"object"}},{"name":"read_asset","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}},{"name":"authorize_upload","inputSchema":{"type":"object"}},{"name":"upload_asset","inputSchema":{"type":"object"}}]}}`
		case "tools/call":
			if r.URL.String() != artifactsURL {
				t.Fatal("asset action reached an unexpected upstream")
			}
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatal(err)
			}
			name := r.Header.Get("Mcp-Name")
			args := ojson.GetBytes(raw, "params.arguments")
			switch name {
			case artifactCopyAssetsTool:
				if r.Header.Get("Authorization") != "Bearer sk-ant-oat-a" ||
					args.Get("from").String() != "source" || args.Get("slug").String() != "destination" ||
					args.Get("ids.0").String() != "opaque-source-id" {
					t.Fatal("asset copy did not preserve the account and source and destination")
				}
			case artifactDeleteAssetTool:
				if r.Header.Get("Authorization") != "Bearer sk-ant-oat-b" ||
					args.Get("slug").String() != "artifact" || args.Get("id").String() != "opaque-delete-id" {
					t.Fatal("asset deletion did not preserve the account and asset ID")
				}
			default:
				t.Fatal("unexpected asset operation")
			}
			steps = append(steps, name)
			body = `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"fixture receipt"}]}}`
		default:
			t.Fatal("unexpected Artifact request")
		}
		return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})

	tools := gateway.tools(ctx, "operator")
	if len(tools) != 2 {
		t.Fatalf("want two independently granted mutations, got %d tools", len(tools))
	}
	var copyTool, deleteTool target
	for _, tool := range tools {
		switch {
		case tool.alias == "a" && tool.upstreamName == artifactCopyAssetsTool:
			copyTool = tool
		case tool.alias == "b" && tool.upstreamName == artifactDeleteAssetTool:
			deleteTool = tool
		default:
			t.Fatal("asset discovery crossed account grant boundaries")
		}
	}
	copyArgs := map[string]json.RawMessage{"from": json.RawMessage(`"source"`), "slug": json.RawMessage(`"destination"`), "ids": json.RawMessage(`["opaque-source-id"]`)}
	deleteArgs := map[string]json.RawMessage{"slug": json.RawMessage(`"artifact"`), "id": json.RawMessage(`"opaque-delete-id"`)}
	for _, key := range []string{"reader", "uploader"} {
		for _, tool := range gateway.tools(ctx, key) {
			if tool.upstreamName == artifactCopyAssetsTool || tool.upstreamName == artifactDeleteAssetTool {
				t.Fatal("read or upload grant exposed a mutation")
			}
		}
		if _, err := gateway.invoke(ctx, key, copyTool, copyArgs); err == nil {
			t.Fatal("asset copy was allowed without its own grant")
		}
		if _, err := gateway.invoke(ctx, key, deleteTool, deleteArgs); err == nil || len(steps) != 0 {
			t.Fatal("asset deletion reached the provider without its own grant")
		}
	}
	if _, err := gateway.invoke(ctx, "operator", copyTool, copyArgs); err != nil {
		t.Fatal(err)
	}
	if _, err := gateway.invoke(ctx, "operator", deleteTool, deleteArgs); err != nil {
		t.Fatal(err)
	}
	revokeDelete = true
	if _, err := gateway.invoke(ctx, "operator", deleteTool, deleteArgs); err == nil ||
		!slices.Equal(steps, []string{artifactCopyAssetsTool, artifactDeleteAssetTool}) {
		t.Fatal("revoked asset grant reached deletion")
	}
}

func TestArtifactAssetMutationValidation(t *testing.T) {
	for _, test := range []struct {
		name, input string
		valid       bool
	}{
		{artifactCopyAssetsTool, `{"slug":"dest","from":"src","paths":["images/pixel.png"]}`, true},
		{artifactCopyAssetsTool, `{"slug":"dest","from":"src","ids":["id"]}`, true},
		{artifactCopyAssetsTool, `{"slug":"dest","from":"src","ids":["id"],"shared_live":"users"}`, true},
		{artifactCopyAssetsTool, `{"slug":"dest","from":"src","ids":["id"],"shared_live":"public"}`, false},
		{artifactCopyAssetsTool, `{"slug":"dest","from":"src","ids":["id"],"paths":["file.png"]}`, false},
		{artifactCopyAssetsTool, `{"slug":"dest","from":"src","ids":["same","same"]}`, false},
		{artifactCopyAssetsTool, `{"slug":"dest","from":"src","paths":["../outside.png"]}`, false},
		{artifactCopyAssetsTool, `{"slug":"dest","from":"src","ids":["id"],"from_account":"other"}`, false},
		{artifactDeleteAssetTool, `{"slug":"dest","id":"id","shared_live":"public","artifact_title":"exact title"}`, true},
		{artifactDeleteAssetTool, `{"slug":"dest","id":"id","shared_live":"public"}`, false},
		{artifactDeleteAssetTool, `{"slug":"dest","id":"id","shared_live":"unknown","artifact_title":"exact title"}`, false},
		{artifactDeleteAssetTool, `{"slug":"dest","ids":["id"]}`, false},
		{artifactDeleteAssetTool, `{"slug":"dest"}`, false},
	} {
		var args map[string]json.RawMessage
		if err := json.Unmarshal([]byte(test.input), &args); err != nil {
			t.Fatal(err)
		}
		if err := validateArtifactCall(test.name, args); (err == nil) != test.valid {
			t.Errorf("%s validation for %s = %v, want valid %t", test.name, test.input, err, test.valid)
		}
	}
}
