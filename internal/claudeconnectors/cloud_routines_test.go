package claudeconnectors

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	claudeauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth/claude"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestClaudeCloudRoutineReadGrants(t *testing.T) {
	ctx := t.Context()
	manager := coreauth.NewManager(nil, nil, nil)
	bindings := make(map[string]config.OAuthCapabilityAccount)
	for _, alias := range []string{"a", "b"} {
		subject, org := "subject-"+alias, "org-"+alias
		_, err := manager.Register(ctx, &coreauth.Auth{ID: alias, Provider: "claude", Metadata: map[string]any{
			"access_token": "sk-ant-oat-" + alias, "account_uuid": subject, "organization_uuid": org,
		}})
		if err != nil {
			t.Fatal(err)
		}
		bindings[alias] = config.OAuthCapabilityAccount{Provider: "claude", CredentialID: alias, Subject: subject, Organization: org}
	}
	grants := []config.OAuthCapabilityGrant{
		{ClientKey: "inventory", Accounts: map[string][]string{"a": {"claude.cloud.routines.list"}}},
		{ClientKey: "reader", Accounts: map[string][]string{
			"a": {"claude.cloud.routines.read", "claude.cloud.routines.runs"}, "b": {"claude.cloud.routines.runs"},
		}},
	}
	cfg := &config.SDKConfig{OAuthCapabilityAccounts: bindings, OAuthCapabilityGrants: &grants}
	g := New(manager, func() *config.SDKConfig { return cfg })
	var calls, runReads int
	var revoke bool
	g.client.Transport = roundTrip(func(req *http.Request) (*http.Response, error) {
		calls++
		alias := strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer sk-ant-oat-")
		if (alias != "a" && alias != "b") || req.Method != http.MethodGet {
			t.Fatal("unexpected scheduled task credential or method")
		}
		const routine = `{"id":"trig_fixture","name":"Morning fixture","enabled":true,"cron_expression":"0 8 * * *","api_token_hint":"hidden","job_config":{"prompt":"hidden"}}`
		var body string
		code := http.StatusOK
		if req.URL.String() == claudeauth.ProfileURL {
			body = fmt.Sprintf(`{"account":{"uuid":"subject-%s"},"organization":{"uuid":"org-%s"}}`, alias, alias)
		} else {
			if req.Header.Get("X-Organization-UUID") != "org-"+alias ||
				req.Header.Get("Anthropic-Beta") != "ccr-byoc-2025-07-29,ccr-triggers-2026-01-30" {
				t.Fatal("scheduled task request omitted its account or beta header")
			}
			switch req.URL.Path {
			case "/v1/code/triggers":
				if alias != "a" || req.URL.Query().Get("cursor") != "page=1" || req.URL.Query().Get("limit") != "2" {
					t.Fatal("unexpected scheduled task listing route")
				}
				body = `{"data":[` + routine + `],"next_cursor":"page=2","has_more":true}`
			case "/v1/code/triggers/trig_fixture":
				if alias == "b" {
					code, body = http.StatusNotFound, `{}`
				} else {
					body = `{"trigger":` + routine + `,"no_trusted_device_stamp":"hidden"}`
				}
				if revoke {
					delete(grants[1].Accounts, "a")
				}
			case "/v1/code/sessions":
				if alias != "a" || req.URL.Query().Get("trigger_id") != "trig_fixture" {
					t.Fatal("scheduled run lookup reached the wrong task or account")
				}
				runReads++
				body = `{"data":[{"id":"cse_run","title":"Routine run","configuration":"hidden"}],"resume_token":"hidden"}`
			default:
				t.Fatal("unexpected scheduled task provider route")
			}
		}
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})
	inventory := g.tools(ctx, "inventory")
	entries := g.tools(ctx, "reader")
	if len(inventory) != 1 || len(entries) != 3 {
		t.Fatal("scheduled task catalog exposed the wrong grants")
	}
	q := map[string]json.RawMessage{"trigger_id": json.RawMessage(`"trig_fixture"`)}
	for _, entry := range entries {
		if _, err := g.invoke(ctx, "inventory", entry, q); err == nil || calls != 0 {
			t.Fatal("a listing grant allowed detail or run queries")
		}
	}
	raw, err := g.invoke(ctx, "inventory", inventory[0], map[string]json.RawMessage{
		"limit": json.RawMessage(`2`), "cursor": json.RawMessage(`"page=1"`),
	})
	if err != nil || ojson.GetBytes(raw, "structuredContent.next_cursor").String() != "page=2" ||
		ojson.GetBytes(raw, "structuredContent.data.0.id").String() != "trig_fixture" || strings.Contains(string(raw), "hidden") {
		t.Fatalf("unexpected scheduled task list: %v", err)
	}
	var ownedRuns target
	for _, entry := range entries {
		switch {
		case entry.alias == "b":
			if _, err := g.invoke(ctx, "reader", entry, q); err == nil || runReads != 0 {
				t.Fatal("the non-owning account reached run history")
			}
		case entry.accountTool.cloud == cloudRoutineDetail:
			raw, err = g.invoke(ctx, "reader", entry, q)
			if err != nil || ojson.GetBytes(raw, "structuredContent.name").String() != "Morning fixture" || strings.Contains(string(raw), "hidden") {
				t.Fatalf("unexpected scheduled task metadata: %v", err)
			}
		default:
			ownedRuns = entry
		}
	}
	raw, err = g.invoke(ctx, "reader", ownedRuns, q)
	if err != nil || runReads != 1 || ojson.GetBytes(raw, "structuredContent.data.0.id").String() != "cse_run" || strings.Contains(string(raw), "hidden") {
		t.Fatalf("unexpected scheduled task runs: %v", err)
	}
	revoke = true
	if _, err := g.invoke(ctx, "reader", ownedRuns, q); err == nil || runReads != 1 {
		t.Fatal("revocation after ownership verification did not stop the run lookup")
	}
}
