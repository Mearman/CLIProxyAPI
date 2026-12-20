package claudeconnectors

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	claudeauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth/claude"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestClaudeCloudRoutineTimezoneCron(t *testing.T) {
	for _, expr := range []string{"0 7 * * 1", "CRON_TZ=Europe/London 0 7 * * 1"} {
		raw, err := json.Marshal(expr)
		if err != nil {
			t.Fatal(err)
		}
		fields, err := cloudRoutineWriteFields(cloudRoutineUpdate, map[string]json.RawMessage{"cron_expression": raw}, "")
		if err != nil || fields["cron_expression"] != expr {
			t.Fatalf("schedule did not preserve %q: %v", expr, err)
		}
	}
}

func TestClaudeCloudRoutineWriteGrants(t *testing.T) {
	ctx := t.Context()
	manager := coreauth.NewManager(nil, nil, nil)
	_, err := manager.Register(ctx, &coreauth.Auth{ID: "b", Provider: "claude", Metadata: map[string]any{
		"access_token": "sk-ant-oat-b", "account_uuid": "subject-b", "organization_uuid": "org-b",
	}})
	if err != nil {
		t.Fatal(err)
	}
	grants := []config.OAuthCapabilityGrant{
		{ClientKey: "reader", Accounts: map[string][]string{"b": {"claude.cloud.routines.read"}}},
		{ClientKey: "operator", Accounts: map[string][]string{"b": {
			"claude.cloud.routines.create", "claude.cloud.routines.update", "claude.cloud.routines.set_enabled",
			"claude.cloud.routines.run", "claude.cloud.routines.delete", "claude.cloud.routines.update_prompt",
		}}},
		{ClientKey: "scheduler", Accounts: map[string][]string{"b": {"claude.cloud.routines.update"}}},
		{ClientKey: "connector-admin", Accounts: map[string][]string{"b": {"claude.cloud.routines.clear_connectors"}}},
	}
	cfg := &config.SDKConfig{OAuthCapabilityGrants: &grants, OAuthCapabilityAccounts: map[string]config.OAuthCapabilityAccount{
		"b": {Provider: "claude", CredentialID: "b", Subject: "subject-b", Organization: "org-b"},
	}}
	g := New(manager, func() *config.SDKConfig { return cfg })
	var calls, writes int
	var foreign, revoke, unverifiedCreate, active bool
	connections := `[]`
	const routine = `{"trigger":{"id":"trig_fixture","enabled":false,"mcp_connections":[],"api_token_hint":"hidden"}}`
	g.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Header.Get("Authorization") != "Bearer sk-ant-oat-b" {
			t.Fatal("scheduled task used the wrong OAuth account")
		}
		var body string
		status := http.StatusOK
		if r.Method != http.MethodGet {
			writes++
		}
		switch r.Method + " " + r.URL.String() {
		case "GET " + claudeauth.ProfileURL:
			body = `{"account":{"uuid":"subject-b"},"organization":{"uuid":"org-b"}}`
		case "GET " + cloudEnvironmentsURL + "/env_fixture":
			body = `{"id":"env_fixture"}`
		case "GET " + cloudRoutinesURL + "/trig_fixture":
			body = `{"trigger":{"id":"trig_fixture","mcp_connections":` + connections + `,"job_config":{"ccr":{"environment_id":"env_fixture","session_context":{"model":"unchanged"},"events":[{"data":{"type":"user","uuid":"old","message":{"role":"user","content":"hidden"}}}]}}}}`
			if !active {
				doc := ojson.NewDocString(body)
				if err := doc.Set("trigger.enabled", false); err != nil {
					t.Fatal(err)
				}
				body = doc.String()
			}
			if foreign {
				status, body = http.StatusNotFound, `{}`
			}
			if revoke {
				delete(grants[1].Accounts, "b")
			}
		case "POST " + cloudRoutinesURL:
			raw, err := io.ReadAll(r.Body)
			doc := ojson.ParseBytes(raw)
			if err != nil || doc.Get("enabled").Type != ojson.False ||
				doc.Get("clear_mcp_connections").Type != ojson.True ||
				doc.Get("job_config.ccr.environment_id").String() != "env_fixture" ||
				doc.Get("job_config.ccr.events.0.data.message.content").String() != "Reply with a fixture" ||
				!strings.Contains(r.Header.Get("Anthropic-Beta"), "ccr-triggers-2026-01-30") {
				t.Fatal("schedule creation did not use a disabled task and the selected environment")
			}
			body = routine
			if unverifiedCreate {
				body = `{"trigger":{"id":"trig_fixture","enabled":false}}`
			}
		case "POST " + cloudRoutinesURL + "/trig_fixture":
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatal(err)
			}
			switch string(raw) {
			case `{"name":"Renamed"}`:
				body = `{"trigger":{"id":"trig_fixture","name":"Renamed"}}`
			case `{"clear_mcp_connections":true}`:
				body = routine
			case `{"enabled":false}`:
				body = routine
			case `{"enabled":true}`:
				body = `{"trigger":{"id":"trig_fixture","enabled":true}}`
			default:
				doc := ojson.ParseBytes(raw)
				if doc.Get("job_config.ccr.environment_id").String() != "env_fixture" ||
					doc.Get("job_config.ccr.session_context.model").String() != "unchanged" ||
					doc.Get("job_config.ccr.events.0.data.message.content").String() != "Replacement" ||
					doc.Get("job_config.ccr.events.0.data.uuid").String() == "old" {
					t.Fatal("prompt change did not preserve the scheduled task configuration")
				}
				body = routine
			}
		case "POST " + cloudRoutinesURL + "/trig_fixture/run":
			body = `{"trigger":{"id":"trig_fixture"},"session_id":"cse_run","conversation_id":"hidden"}`
		case "DELETE " + cloudRoutinesURL + "/trig_fixture":
			body = ""
		default:
			t.Fatal("unexpected scheduled task write route")
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})
	tools := map[cloudOperation]target{}
	for _, entry := range g.tools(ctx, "operator") {
		tools[entry.accountTool.cloud] = entry
	}
	if len(tools) != 6 {
		t.Fatal("scheduled task writes did not expose independent grants")
	}
	create := map[string]json.RawMessage{
		"name": json.RawMessage(`"Fixture"`), "environment_id": json.RawMessage(`"env_fixture"`),
		"text":        json.RawMessage(`"Reply with a fixture"`),
		"run_once_at": json.RawMessage(`"` + time.Now().Add(time.Hour).UTC().Format(time.RFC3339) + `"`),
	}
	id := json.RawMessage(`"trig_fixture"`)
	selected := map[string]json.RawMessage{"trigger_id": id}
	prompt := map[string]json.RawMessage{"trigger_id": id, "text": json.RawMessage(`"Replacement"`)}
	if _, err := g.invoke(ctx, "reader", tools[cloudRoutineRun], selected); err == nil || calls != 0 {
		t.Fatal("read grant authorized starting a task")
	}
	if _, err := g.invoke(ctx, "scheduler", tools[cloudRoutineUpdatePrompt], prompt); err == nil || calls != 0 {
		t.Fatal("schedule update authorized changing the prompt")
	}
	create["enabled"] = json.RawMessage(`true`)
	if _, err := g.invoke(ctx, "operator", tools[cloudRoutineCreate], create); err == nil || calls != 0 {
		t.Fatal("creation allowed a caller to activate the schedule")
	}
	delete(create, "enabled")
	for _, test := range []struct {
		op   cloudOperation
		args map[string]json.RawMessage
		key  string
		want string
	}{
		{cloudRoutineCreate, create, "id", "trig_fixture"},
		{cloudRoutineUpdate, map[string]json.RawMessage{"trigger_id": id, "name": json.RawMessage(`"Renamed"`)}, "name", "Renamed"},
		{cloudRoutineSetEnabled, map[string]json.RawMessage{"trigger_id": id, "enabled": json.RawMessage(`true`)}, "enabled", "true"},
		{cloudRoutineRun, selected, "session_id", "cse_run"},
		{cloudRoutineUpdatePrompt, prompt, "id", "trig_fixture"},
		{cloudRoutineDelete, selected, "deleted", "true"},
	} {
		raw, err := g.invoke(ctx, "operator", tools[test.op], test.args)
		if err != nil || ojson.GetBytes(raw, "structuredContent."+test.key).String() != test.want || strings.Contains(string(raw), "hidden") {
			t.Fatalf("scheduled task operation %d returned an unexpected receipt: %v", test.op, err)
		}
	}
	foreign = true
	if _, err := g.invoke(ctx, "operator", tools[cloudRoutineDelete], selected); err == nil || writes != 6 {
		t.Fatal("a scheduled task outside the selected account reached deletion")
	}
	foreign = false
	for _, list := range []string{`[{"connector_uuid":"hidden"}]`, `null`, `{}`} {
		connections = list
		for _, test := range []struct {
			op   cloudOperation
			args map[string]json.RawMessage
		}{
			{cloudRoutineRun, selected},
			{cloudRoutineUpdatePrompt, prompt},
			{cloudRoutineUpdate, map[string]json.RawMessage{"trigger_id": id, "name": json.RawMessage(`"Renamed"`)}},
			{cloudRoutineSetEnabled, map[string]json.RawMessage{"trigger_id": id, "enabled": json.RawMessage(`true`)}},
		} {
			if _, err := g.invoke(ctx, "operator", tools[test.op], test.args); err == nil || writes != 6 {
				t.Fatalf("operation %d reached a write without verified connector isolation", test.op)
			}
		}
	}
	connections = `[{"connector_uuid":"hidden"}]`
	disable := map[string]json.RawMessage{"trigger_id": id, "enabled": json.RawMessage(`false`)}
	if _, err := g.invoke(ctx, "operator", tools[cloudRoutineSetEnabled], disable); err != nil || writes != 7 {
		t.Fatal("operator could not pause a task with an attached connector")
	}
	unverifiedCreate = true
	if _, err := g.invoke(ctx, "operator", tools[cloudRoutineCreate], create); err == nil || writes != 8 {
		t.Fatal("provider creation without confirmed connector isolation returned success")
	}
	adminTools := g.tools(ctx, "connector-admin")
	if len(adminTools) != 1 || adminTools[0].accountTool.cloud != cloudRoutineClearConnectors {
		t.Fatal("connector removal did not have a separate grant")
	}
	if _, err := g.invoke(ctx, "operator", adminTools[0], selected); err == nil || writes != 8 {
		t.Fatal("routine operator grant allowed connector removal")
	}
	active = true
	if _, err := g.invoke(ctx, "connector-admin", adminTools[0], selected); err == nil || writes != 8 {
		t.Fatal("connector removal modified a task without verified disabled state")
	}
	active = false
	if raw, err := g.invoke(ctx, "connector-admin", adminTools[0], selected); err != nil ||
		writes != 9 || ojson.GetBytes(raw, "structuredContent.id").String() != "trig_fixture" {
		t.Fatalf("connector admin could not clear a disabled task: %v", err)
	}
	connections, revoke = `[]`, true
	if _, err := g.invoke(ctx, "operator", tools[cloudRoutineRun], selected); err == nil || writes != 9 {
		t.Fatal("a scheduled task started after grant revocation")
	}
}
