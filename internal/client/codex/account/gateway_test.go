package account

import (
	"bufio"
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestGatewayScopesAccountReadsByClientAndOperation(t *testing.T) {
	manager := coreauth.NewManager(nil, nil, nil)
	accounts := make(map[string]config.OAuthCapabilityAccount)
	for _, alias := range []string{"one", "two"} {
		_, err := manager.Register(t.Context(), &coreauth.Auth{ID: alias, Provider: "codex", Metadata: map[string]any{
			"access_token": "test-" + alias, "email": alias + "@example.test", "account_id": "shared-workspace",
		}})
		if err != nil {
			t.Fatal(err)
		}
		accounts[alias] = config.OAuthCapabilityAccount{Provider: "codex", CredentialID: alias, Subject: alias + "@example.test", Organization: "shared-workspace"}
	}
	grants := []config.OAuthCapabilityGrant{
		{ClientKey: "first", Accounts: map[string][]string{"one": {"codex.account.usage"}, "two": {"codex.account.limits"}}},
		{ClientKey: "second", Accounts: map[string][]string{"two": {"codex.account.usage"}}},
	}
	cfg := &config.SDKConfig{CodexAccountAppServer: "/trusted/codex", OAuthCapabilityAccounts: accounts, OAuthCapabilityGrants: &grants}
	g := New(manager, func() *config.SDKConfig { return cfg })
	calls := 0
	g.query = func(_ context.Context, _ string, credential *coreauth.Auth, method string, _ any) (json.RawMessage, error) {
		calls++
		return json.Marshal(map[string]string{"account": credential.ID, "method": method})
	}
	rpc := func(client, method string, params map[string]any) (int, ojson.Result) {
		t.Helper()
		body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, ClientPath, bytes.NewReader(body))
		w := httptest.NewRecorder()
		g.ServeClient(w, r, client)
		return w.Code, ojson.ParseBytes(w.Body.Bytes())
	}
	status, first := rpc("first", "tools/list", nil)
	if status != http.StatusOK || len(first.Get("result.tools").Array()) != 2 {
		t.Fatal("first client should see two scoped operations")
	}
	_, second := rpc("second", "tools/list", nil)
	if len(second.Get("result.tools").Array()) != 1 || !strings.HasSuffix(second.Get("result.tools.0.name").String(), "account_usage") {
		t.Fatal("shared account leaked its limits tool to the second client")
	}
	var limit string
	for _, tool := range first.Get("result.tools").Array() {
		if name := tool.Get("name").String(); strings.HasSuffix(name, "account_limits") {
			limit = name
		}
	}
	params := map[string]any{"name": limit}
	if _, response := rpc("second", "tools/call", params); !response.Get("error").Exists() || calls != 0 {
		t.Fatal("guessed operation name bypassed authorization")
	}
	if _, response := rpc("first", "tools/call", params); response.Get("result.structuredContent.account").String() != "two" ||
		response.Get("result.structuredContent.method").String() != "account/rateLimits/read" || calls != 1 {
		t.Fatal("limits did not execute on the account bound to the tool")
	}
	delete(grants[0].Accounts, "two")
	if _, response := rpc("first", "tools/call", params); !response.Get("error").Exists() || calls != 1 {
		t.Fatal("a revoked operation reached the provider")
	}
	grants[0].Accounts["two"] = []string{"codex.account.limits"}
	g.query = func(_ context.Context, _ string, credential *coreauth.Auth, _ string, _ any) (json.RawMessage, error) {
		calls++
		accounts["two"] = accounts["one"]
		return json.Marshal(map[string]string{"account": credential.ID})
	}
	if _, response := rpc("first", "tools/call", params); !response.Get("error").Exists() || calls != 2 {
		t.Fatal("a result from the previous account was returned after its alias changed")
	}
	if _, response := rpc("first", "tools/call", params); !response.Get("error").Exists() || calls != 2 {
		t.Fatal("the old tool name was reused for a different account")
	}

	if status, _ := rpc("unknown", "tools/list", nil); status != http.StatusForbidden {
		t.Fatal("unknown principal could access the account gateway")
	}
}

func TestAppRPCRejectsRefreshAndOmitsUnneededParams(t *testing.T) {
	var input bytes.Buffer
	output := strings.NewReader(`{"method":"account/updated","params":{}}` + "\n" +
		`{"id":77,"method":"account/chatgptAuthTokens/refresh","params":{}}` + "\n" +
		`{"id":1,"result":{"rateLimits":{}}}` + "\n")
	rpc := appRPC{input: json.NewEncoder(&input), output: bufio.NewScanner(output)}
	result, err := rpc.request("account/rateLimits/read", nil)
	if err != nil || !ojson.GetBytes(result, "rateLimits").Exists() {
		t.Fatalf("app-server response was not recovered: %v", err)
	}
	request, reply, _ := strings.Cut(input.String(), "\n")
	if ojson.Get(request, "params").Exists() || ojson.Get(reply, "id").Int() != 77 || !ojson.Get(reply, "error").Exists() {
		t.Fatal("incorrect app-server message or refresh handling")
	}
}

func TestCodexAppDiscoveryRestrictsProviderParameters(t *testing.T) {
	var op operation
	for _, candidate := range operations {
		if candidate.method == listAppsMethod {
			op = candidate
		}
	}
	got, err := op.requestParams(map[string]json.RawMessage{
		"cursor": json.RawMessage(`"page-next"`), "limit": json.RawMessage(`25`),
	})
	params, ok := got.(map[string]any)
	if err != nil || !ok || params["cursor"] != "page-next" || params["limit"] != 25 || params["forceRefetch"] != true {
		t.Fatalf("app listing arguments = %v, %v", got, err)
	}
	for _, args := range []map[string]json.RawMessage{
		{"threadId": json.RawMessage(`"other-thread"`)},
		{"forceRefetch": json.RawMessage(`false`)},
		{"cursor": json.RawMessage(`null`)},
		{"limit": json.RawMessage(`101`)},
	} {
		if _, err := op.requestParams(args); err == nil {
			t.Fatalf("accepted invalid app listing arguments %v", args)
		}
	}
}

func TestCodexAppInspectionForcesMetadataScope(t *testing.T) {
	var metadata, installed operation
	for _, candidate := range operations {
		switch candidate.method {
		case readAppsMethod:
			metadata = candidate
		case "app/installed":
			installed = candidate
		}
	}
	got, err := metadata.requestParams(map[string]json.RawMessage{"appIds": json.RawMessage(`["app-one","app-two"]`)})
	params, ok := got.(map[string]any)
	if err != nil || !ok || params["includeTools"] != true || len(params["appIds"].([]string)) != 2 {
		t.Fatalf("metadata query did not request tool summaries: %v %v", got, err)
	}
	for _, args := range []map[string]json.RawMessage{
		{"appIds": json.RawMessage(`[]`)},
		{"appIds": json.RawMessage(`["app"]`), "threadId": json.RawMessage(`"another-thread"`)},
		{"appIds": json.RawMessage(`["  "]`)},
	} {
		if _, err := metadata.requestParams(args); err == nil {
			t.Fatalf("accepted invalid app metadata arguments %v", args)
		}
	}
	if _, err := installed.requestParams(map[string]json.RawMessage{"threadId": json.RawMessage(`"another-thread"`)}); err == nil {
		t.Fatal("installed app query accepted a caller-chosen thread")
	}
	got, err = installed.requestParams(nil)
	if err != nil || !got.(map[string]bool)["forceRefresh"] {
		t.Fatal("installed app query did not request the current runtime state")
	}
}
