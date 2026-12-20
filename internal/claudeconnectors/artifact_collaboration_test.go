package claudeconnectors

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestArtifactCollaborationAccountGrants(t *testing.T) {
	ctx := t.Context()
	manager := coreauth.NewManager(nil, nil, nil)
	accounts := make(map[string]config.OAuthCapabilityAccount)
	for _, id := range []string{"owner", "collaborator"} {
		if _, err := manager.Register(ctx, &coreauth.Auth{ID: id, Provider: "claude", Metadata: map[string]any{
			"access_token": "sk-ant-oat-" + id, "account_uuid": id, "organization_uuid": "org",
		}}); err != nil {
			t.Fatal(err)
		}
		accounts[id] = config.OAuthCapabilityAccount{Provider: "claude", CredentialID: id, Subject: id, Organization: "org"}
	}
	grants := []config.OAuthCapabilityGrant{
		{ClientKey: "operator", Accounts: map[string][]string{
			"owner":        {artifactCommentResolveCapability},
			"collaborator": {artifactCommentReplyCapability, artifactInspectCapability + "/read_comments"},
		}},
		{ClientKey: "reader", Accounts: map[string][]string{"owner": {artifactInspectCapability}}},
	}
	cfg := &config.SDKConfig{OAuthCapabilityAccounts: accounts, OAuthCapabilityGrants: &grants}
	gateway := New(manager, func() *config.SDKConfig { return cfg })
	var requests []string
	gateway.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != artifactsURL {
			t.Fatalf("unexpected provider endpoint: %s", r.URL)
		}
		status := http.StatusOK
		var body string
		switch r.Header.Get("Mcp-Method") {
		case "initialize":
			body = `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`
		case "notifications/initialized":
			status = http.StatusAccepted
		case "tools/list":
			body = `{"jsonrpc":"2.0","id":1,"result":{"tools":[
				{"name":"read_comments","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}},
				{"name":"read_declaration","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}},
				{"name":"watch","inputSchema":{"type":"object"}},
				{"name":"unwatch","inputSchema":{"type":"object"}},
				{"name":"resolve_comment","inputSchema":{"type":"object","properties":{"asked_in":{"type":"string"}}}},
				{"name":"reply_shared_comment","inputSchema":{"type":"object","properties":{"asked_in":{"type":"string"}}}}
			]}}`
		case "tools/call":
			subject := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer sk-ant-oat-")
			requests = append(requests, subject+"/"+r.Header.Get("Mcp-Name"))
			body = `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}`
		default:
			t.Error("unexpected provider operation")
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})
	targets := make(map[string]target)
	for _, entry := range gateway.tools(ctx, "operator") {
		targets[entry.upstreamName] = entry
		if ojson.GetBytes(entry.InputSchema, "properties.asked_in").Exists() {
			t.Fatal("a provider-specific approval assertion leaked into a proxy schema")
		}
	}
	if len(targets) != 3 || targets["read_declaration"].Name != "" || targets["watch"].Name != "" {
		t.Fatal("operator catalog expanded beyond the exact Artifact scopes")
	}
	if entries := gateway.tools(ctx, "reader"); len(entries) != 2 {
		t.Fatal("existing wide inspection grant should retain both read-only tools")
	}
	reply := map[string]json.RawMessage{"slug": json.RawMessage(`"same-slug"`), "thread": json.RawMessage(`"thread"`), "text": json.RawMessage(`"fixture"`)}
	reply["asked_in"] = json.RawMessage(`"chat"`)
	if _, err := gateway.invoke(ctx, "operator", targets["reply_shared_comment"], reply); err == nil {
		t.Fatal("an approval assertion reached the reply operation")
	}
	delete(reply, "asked_in")
	if _, err := gateway.invoke(ctx, "reader", targets["reply_shared_comment"], reply); err == nil || len(requests) != 0 {
		t.Fatal("another principal invoked the granted comment tool")
	}
	for _, call := range []struct {
		operation, account string
		input              map[string]json.RawMessage
	}{
		{"read_comments", "collaborator", map[string]json.RawMessage{"slug": reply["slug"]}},
		{"reply_shared_comment", "collaborator", reply},
		{"resolve_comment", "owner", map[string]json.RawMessage{"slug": reply["slug"], "thread": reply["thread"]}},
	} {
		if _, err := gateway.invoke(ctx, "operator", targets[call.operation], call.input); err != nil {
			t.Fatalf("could not invoke %s: %v", call.operation, err)
		}
		if got, want := requests[len(requests)-1], fmt.Sprintf("%s/%s", call.account, call.operation); got != want {
			t.Fatalf("provider request = %s, want %s", got, want)
		}
	}
	delete(grants[0].Accounts, "collaborator")
	if _, err := gateway.invoke(ctx, "operator", targets["reply_shared_comment"], reply); err == nil || len(requests) != 3 {
		t.Fatal("a previously injected reply tool bypassed revocation")
	}
}
