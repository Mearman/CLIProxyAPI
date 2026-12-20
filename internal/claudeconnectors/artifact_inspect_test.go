package claudeconnectors

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestArtifactInspectionRequiresCurrentReadOnlyAnnotation(t *testing.T) {
	ctx := t.Context()
	manager := coreauth.NewManager(nil, nil, nil)
	_, err := manager.Register(ctx, &coreauth.Auth{ID: "test", Provider: "claude", Metadata: map[string]any{
		"access_token": "sk-ant-oat-test", "account_uuid": "subject", "organization_uuid": "org",
	}})
	if err != nil {
		t.Fatal(err)
	}
	grants := []config.OAuthCapabilityGrant{
		{ClientKey: "reader", Accounts: map[string][]string{"team": {"claude.artifacts.read"}}},
		{ClientKey: "inspector", Accounts: map[string][]string{"team": {artifactInspectCapability}}},
		{ClientKey: "creator", Accounts: map[string][]string{"team": {"claude.artifacts.create"}}},
	}
	cfg := &config.SDKConfig{OAuthCapabilityGrants: &grants, OAuthCapabilityAccounts: map[string]config.OAuthCapabilityAccount{
		"team": {Provider: "claude", CredentialID: "test", Subject: "subject", Organization: "org"},
	}}
	g := New(manager, func() *config.SDKConfig { return cfg })
	hint := "true"
	calls := 0
	lastCall := ""
	g.client.Transport = roundTrip(func(req *http.Request) (*http.Response, error) {
		status := http.StatusOK
		var body string
		switch req.Header.Get("Mcp-Method") {
		case "initialize":
			body = `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`
		case "notifications/initialized":
			status = http.StatusAccepted
		case "tools/list":
			body = `{"jsonrpc":"2.0","id":1,"result":{"tools":[
				{"name":"list_artifacts","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}},
				{"name":"inspect_types","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":` + hint + `}},
				{"name":"create_from_type","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":false}},
				{"name":"delete_artifact","inputSchema":{"type":"object"},"annotations":{"destructiveHint":true}},
				{"name":"unannotated","inputSchema":{"type":"object"}},
				{"name":"conflicting","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true,"destructiveHint":true}}]}}`
		case "tools/call":
			calls++
			lastCall = req.Header.Get("Mcp-Name")
			body = `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"read-only result"}]}}`
		default:
			t.Error("unexpected upstream operation")
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})
	reads := g.tools(ctx, "reader")
	if len(reads) != 1 || reads[0].upstreamName != "list_artifacts" {
		t.Fatal("existing read grants changed scope")
	}
	if _, err := g.invoke(ctx, "reader", reads[0], nil); err != nil || lastCall != "list_artifacts" {
		t.Fatalf("read-only provider annotation prevented an existing Artifact read: %v", err)
	}
	calls = 0
	inspect := g.tools(ctx, "inspector")
	if len(inspect) != 1 || inspect[0].upstreamName != "inspect_types" {
		t.Fatal("inspection grant exposed a tool without an unambiguous read-only hint")
	}
	if data, err := g.invoke(ctx, "inspector", inspect[0], nil); err != nil ||
		ojson.GetBytes(data, "content.0.text").String() != "read-only result" {
		t.Fatalf("could not call inspected tool: %v", err)
	}
	hint = "false"
	if _, err := g.invoke(ctx, "inspector", inspect[0], nil); err == nil || calls != 1 {
		t.Fatal("stale cached read-only hint allowed a changed upstream capability")
	}
	creation := g.tools(ctx, "creator")
	if len(creation) != 1 || creation[0].upstreamName != "create_from_type" {
		t.Fatal("creation grant should expose exactly the provider's template creation operation")
	}
	input := map[string]json.RawMessage{"slug": json.RawMessage(`"template"`)}
	if _, err := g.invoke(ctx, "reader", creation[0], input); err == nil || calls != 1 {
		t.Fatal("ordinary read grant authorized Artifact creation")
	}
	if _, err := g.invoke(ctx, "creator", creation[0], nil); err == nil || calls != 1 {
		t.Fatal("invalid template creation reached upstream")
	}
	if _, err := g.invoke(ctx, "creator", creation[0], input); err != nil || calls != 2 || lastCall != "create_from_type" {
		t.Fatalf("template creation was not routed to the selected account: %v", err)
	}

}

func TestPrivateArtifactCreationRejectsUpdatesAndSharing(t *testing.T) {
	payload := map[string]json.RawMessage{"content": json.RawMessage(`"<p>test</p>"`), "title": json.RawMessage(`"Private fixture"`)}
	if err := validateArtifactCall("publish_version", payload); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"slug", "base_version", "shared_live"} {
		payload[field] = json.RawMessage(`"outside-grant"`)
		if err := validateArtifactCall("publish_version", payload); err == nil {
			t.Fatalf("private creation allowed %s", field)
		}
		delete(payload, field)
	}
	delete(payload, "content")
	if err := validateArtifactCall("publish_version", payload); err == nil {
		t.Fatal("private creation accepted an empty artifact")
	}
}
