package account

import (
	"bufio"
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestHostedReadRechecksAppServerToolAnnotations(t *testing.T) {
	const status = `{"id":2,"result":{"data":[{"name":"codex_apps","tools":{
		"gmail_list_labels":{"name":"gmail_list_labels","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}},
		"gmail_send":{"name":"gmail_send","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":false}},
		"conflicting":{"name":"conflicting","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true,"destructiveHint":true}},
		"unknown":{"name":"unknown","inputSchema":{"type":"object"}}
	}},{"name":"other","tools":{"unrelated":{"inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}}}}]}}`
	newRPC := func() (*appRPC, *bytes.Buffer) {
		var written bytes.Buffer
		stream := strings.NewReader(`{"id":1,"result":{"thread":{"id":"owned-thread"}}}` + "\n" + strings.ReplaceAll(status, "\n", "") + "\n" +
			`{"id":3,"result":{"content":[{"type":"text","text":"labels"}],"_meta":{"internal":"discard"}}}` + "\n")
		return &appRPC{input: json.NewEncoder(&written), output: bufio.NewScanner(stream)}, &written
	}

	rpc, _ := newRPC()
	result, err := rpc.hostedRead(listHostedReads, hostedReadRequest{query: "gmail"})
	items := ojson.GetBytes(result, "tools").Array()
	if err != nil || len(items) != 1 || items[0].Get("name").String() != "gmail_list_labels" {
		t.Fatalf("unexpected exposed tools: %s, %v", result, err)
	}
	for _, name := range []string{"gmail_send", "conflicting", "unknown", "unrelated"} {
		rpc, written := newRPC()
		_, err := rpc.hostedRead(callHostedRead, hostedReadRequest{name: name, arguments: json.RawMessage(`{}`)})
		if err == nil || strings.Contains(written.String(), "mcpServer/tool/call") {
			t.Fatalf("unapproved app tool %q reached the app server", name)
		}
	}
	rpc, written := newRPC()
	result, err = rpc.hostedRead(callHostedRead, hostedReadRequest{name: "gmail_list_labels", arguments: json.RawMessage(`{}`)})
	if err != nil || ojson.GetBytes(result, "content.0.text").String() != "labels" || ojson.GetBytes(result, "_meta").Exists() ||
		!strings.Contains(written.String(), `"threadId":"owned-thread"`) || !strings.Contains(written.String(), `"server":"codex_apps"`) {
		t.Fatalf("read did not use its own app server thread or strip transport metadata: %s, %v", result, err)
	}
}

func TestHostedReadParamsDoNotAcceptRoutingOverrides(t *testing.T) {
	if _, err := hostedReadParams(callHostedRead, map[string]json.RawMessage{
		"tool": json.RawMessage(`"gmail_list_labels"`), "arguments": json.RawMessage(`{}`),
		"threadId": json.RawMessage(`"foreign-thread"`),
	}); err == nil {
		t.Fatal("accepted a caller-chosen thread")
	}
}

func TestExactHostedGrantScopesDiscoveryAndRejectsOtherCalls(t *testing.T) {
	const allowedName = "gmail_list_labels"
	grants := []config.OAuthCapabilityGrant{{ClientKey: "client", Accounts: map[string][]string{
		"account": {hostedReadGrant + "/" + allowedName, "codex.account.workspace-messages"},
	}}}
	cfg := &config.SDKConfig{
		CodexAccountAppServer: "/trusted/codex",
		OAuthCapabilityGrants: &grants,
		OAuthCapabilityAccounts: map[string]config.OAuthCapabilityAccount{
			"account": {Provider: "codex", CredentialID: "test", Subject: "one@example.test", Organization: "team"},
		},
	}
	manager := coreauth.NewManager(nil, nil, nil)
	if _, err := manager.Register(t.Context(), &coreauth.Auth{ID: "test", Provider: "codex", Metadata: map[string]any{
		"access_token": "fixture", "email": "one@example.test", "account_id": "team",
	}}); err != nil {
		t.Fatal(err)
	}
	g := New(manager, func() *config.SDKConfig { return cfg })
	var calls int
	g.query = func(_ context.Context, _ string, _ *coreauth.Auth, method string, args any) (json.RawMessage, error) {
		calls++
		if method == "account/workspaceMessages/read" {
			return json.RawMessage(`{"featureEnabled":true,"messages":[]}`), nil
		}
		request, ok := args.(hostedReadRequest)
		if !ok || !request.permits(allowedName) || request.permits("another") {
			t.Error("exact grants were not carried into hosted tool routing")
		}
		return json.RawMessage(`{"content":[]}`), nil
	}
	var call, list, notices string
	for _, tool := range g.BindTools("client") {
		switch {
		case strings.HasSuffix(tool.Name, "_app_read_call"):
			call = tool.Name
		case strings.HasSuffix(tool.Name, "_app_read_tools"):
			list = tool.Name
		case strings.HasSuffix(tool.Name, "_workspace_messages"):
			notices = tool.Name
		}
	}
	if call == "" || list == "" || notices == "" {
		t.Fatal("grants did not expose the expected tools")
	}
	if _, err := g.call(t.Context(), "client", list, nil); err != nil {
		t.Fatalf("exact grant could not discover its read tool: %v", err)
	}
	args := map[string]json.RawMessage{"tool": json.RawMessage(`"another"`), "arguments": json.RawMessage(`{}`)}
	if _, err := g.call(t.Context(), "client", call, args); err == nil || calls != 1 {
		t.Fatal("an out-of-scope app tool reached the provider")
	}
	args["tool"] = json.RawMessage(`"gmail_list_labels"`)
	if _, err := g.call(t.Context(), "client", call, args); err != nil || calls != 2 {
		t.Fatalf("authorized app tool failed: %v", err)
	}
	if raw, err := g.call(t.Context(), "client", notices, nil); err != nil ||
		!ojson.GetBytes(raw, "structuredContent.messages").IsArray() {
		t.Fatalf("could not read workspace notices: %v", err)
	}
	grants[0].Accounts["account"] = []string{hostedReadGrant + "/another"}
	if _, err := g.call(t.Context(), "client", call, args); err == nil || calls != 3 {
		t.Fatal("a stale binding was reused after the hosted tool grant changed")
	}
}
