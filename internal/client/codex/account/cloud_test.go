package account

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestLegacyCodexCloudAccountGrants(t *testing.T) {
	manager := coreauth.NewManager(nil, nil, nil)
	bindings := make(map[string]config.OAuthCapabilityAccount)
	for _, alias := range []string{"a", "b"} {
		email, org := alias+"@example.test", "workspace-"+alias
		if _, err := manager.Register(t.Context(), &coreauth.Auth{ID: alias, Provider: "codex", Metadata: map[string]any{
			"access_token": "test-" + alias, "email": email, "account_id": org,
		}}); err != nil {
			t.Fatal(err)
		}
		bindings[alias] = config.OAuthCapabilityAccount{Provider: "codex", CredentialID: alias, Subject: email, Organization: org}
	}
	grants := []config.OAuthCapabilityGrant{
		{ClientKey: "operator", Accounts: map[string][]string{"a": {"codex.cloud.environments.list"}, "b": {"codex.cloud.tasks.read", "codex.cloud.tasks.transcript"}}},
		{ClientKey: "viewer", Accounts: map[string][]string{"a": {"codex.cloud.tasks.read"}}},
		{ClientKey: "metadata", Accounts: map[string][]string{"b": {"codex.cloud.tasks.read"}}},
	}
	cfg := &config.SDKConfig{CodexAccountAppServer: "/trusted/codex", OAuthCapabilityAccounts: bindings, OAuthCapabilityGrants: &grants}
	g := New(manager, func() *config.SDKConfig { return cfg })
	var calls []string
	revokeOnProfile := false
	g.query = func(_ context.Context, _ string, credential *coreauth.Auth, method string, _ any) (json.RawMessage, error) {
		calls = append(calls, credential.ID+" "+method)
		if revokeOnProfile {
			delete(grants[0].Accounts, "b")
		}
		return json.RawMessage(`{}`), nil
	}
	g.queryCloud = func(_ context.Context, _ *config.SDKConfig, credential *coreauth.Auth, request codexCloudRequest) (json.RawMessage, error) {
		calls = append(calls, credential.ID+" "+request.path)
		if request.method == codexCloudEnvironments {
			return projectCodexCloud(request, ojson.Parse(`[{"id":"env_fixture","label":"fixture","secrets":["hidden"],"env_vars":[],"setup":"hidden"}]`))
		}
		if request.method == codexCloudTranscript {
			return projectCodexCloud(request, ojson.Parse(`{
				"current_turn_id":"assistant-turn",
				"turn_mapping":{
					"user-turn":{"id":"user-turn","parent":null,"turn":{"id":"user-turn","role":"user","input_items":[
						{"type":"message","role":"user","content":[{"content_type":"text","text":"question"}]},
						{"type":"message","role":"developer","content":[{"content_type":"text","text":"hidden"}]}
					]}},
					"assistant-turn":{"id":"assistant-turn","parent":"user-turn","turn":{"id":"assistant-turn","role":"assistant","logs":"hidden","output_items":[
						{"type":"message","role":"assistant","content":[{"content_type":"text","text":"answer"},{"content_type":"citation","text":"hidden"}]},
						{"type":"tool_call","content":[{"content_type":"text","text":"hidden"}]}
					]}}
				}
			}`))
		}
		return projectCodexCloud(request, ojson.Parse(`{"task":{"id":"task_fixture","title":"Private fixture"},"current_assistant_turn":{"id":"turn_fixture","logs":"hidden","debug_metadata":"hidden"}}`))
	}
	var env, detail, transcript target
	for _, entry := range g.targets(cfg, "operator") {
		switch entry.operation.method {
		case codexCloudEnvironments:
			env = entry
		case codexCloudTask:
			detail = entry
		case codexCloudTranscript:
			transcript = entry
		}
	}
	if env.credential == nil || detail.credential == nil || transcript.credential == nil {
		t.Fatal("could not discover the operator's Cloud reads")
	}
	input := map[string]json.RawMessage{"task_id": json.RawMessage(`"task_fixture"`)}
	if _, err := g.call(t.Context(), "viewer", detail.tool.Name, input); err == nil || len(calls) != 0 {
		t.Fatal("guessing a Cloud tool name reached an ungranted workspace")
	}
	if _, err := g.call(t.Context(), "metadata", transcript.tool.Name, input); err == nil || len(calls) != 0 {
		t.Fatal("task metadata access permitted an ungranted transcript")
	}
	if _, err := g.call(t.Context(), "operator", detail.tool.Name, map[string]json.RawMessage{"task_id": json.RawMessage(`"task_../unexpected"`)}); err == nil || len(calls) != 0 {
		t.Fatal("invalid task ID reached the provider")
	}
	result, err := g.call(t.Context(), "operator", env.tool.Name, nil)
	if err != nil || !strings.Contains(string(result), "env_fixture") || strings.Contains(string(result), "hidden") {
		t.Fatalf("environment projection returned unexpected fields: %v", err)
	}
	result, err = g.call(t.Context(), "operator", detail.tool.Name, input)
	if err != nil || !strings.Contains(string(result), "turn_fixture") || strings.Contains(string(result), "hidden") {
		t.Fatalf("task projection returned unexpected fields: %v", err)
	}
	result, err = g.call(t.Context(), "operator", transcript.tool.Name, input)
	if err != nil {
		t.Fatal(err)
	}
	doc := ojson.GetBytes(result, "structuredContent")
	if doc.Get("task_id").String() != "task_fixture" ||
		doc.Get("current_turn_id").String() != "assistant-turn" ||
		doc.Get("turns.assistant-turn.parent").String() != "user-turn" ||
		doc.Get("turns.assistant-turn.messages.0.0").String() != "answer" ||
		doc.Get("turns.user-turn.messages.0.0").String() != "question" ||
		strings.Contains(string(result), "hidden") {
		t.Fatal("transcript did not preserve messages and turn ownership without private execution data")
	}
	if !slices.Equal(calls, []string{"a account/read", "a /environments", "b account/read", "b /tasks/task_fixture", "b account/read", "b /tasks/task_fixture/turns"}) {
		t.Fatalf("Cloud reads used unexpected routes: %v", calls)
	}
	revokeOnProfile = true
	if _, err := g.call(t.Context(), "operator", transcript.tool.Name, input); err == nil || len(calls) != 7 {
		t.Fatal("revocation during profile verification did not stop the transcript request")
	}
}
