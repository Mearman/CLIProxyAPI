package claudeconnectors

import (
	"archive/zip"
	"bytes"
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

func TestClaudeAccountSkillGrants(t *testing.T) {
	manager := coreauth.NewManager(nil, nil, nil)
	ctx := t.Context()
	for _, id := range []string{"a", "b"} {
		if _, err := manager.Register(ctx, &coreauth.Auth{ID: id, Provider: "claude", Metadata: map[string]any{
			"access_token": "sk-ant-oat-" + id, "account_uuid": "subject-" + id, "organization_uuid": "org-" + id,
		}}); err != nil {
			t.Fatal(err)
		}
	}
	grants := []config.OAuthCapabilityGrant{
		{ClientKey: "reader", Accounts: map[string][]string{"b": {claudeSkillsReadGrant}}},
		{ClientKey: "lister", Accounts: map[string][]string{"b": {claudeSkillsListGrant}}},
		{ClientKey: "files", Accounts: map[string][]string{"b": {claudeSkillFilesGrant}}},
	}
	cfg := &config.SDKConfig{OAuthCapabilityGrants: &grants, OAuthCapabilityAccounts: map[string]config.OAuthCapabilityAccount{
		"a": {Provider: "claude", CredentialID: "a", Subject: "subject-a", Organization: "org-a"},
		"b": {Provider: "claude", CredentialID: "b", Subject: "subject-b", Organization: "org-b"},
	}}
	gateway := New(manager, func() *config.SDKConfig { return cfg })
	reads, lists := gateway.tools(ctx, "reader"), gateway.tools(ctx, "lister")
	files := gateway.tools(ctx, "files")
	if len(reads) != 1 || len(lists) != 1 || len(files) != 1 || !strings.HasPrefix(reads[0].Description, "Account b.") {
		t.Fatal("account skill tools were not independently granted")
	}
	policy := `{"restrictions":{},"compliance_taints":[]}`
	var revokeAfterList bool
	calls, downloads := 0, 0
	gateway.client.Transport = roundTrip(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.Method != http.MethodGet || req.Header.Get("Authorization") != "Bearer sk-ant-oat-b" {
			t.Fatal("skill request used an unexpected operation or account")
		}
		var body string
		switch req.URL.String() {
		case claudeauth.ProfileURL:
			body = `{"account":{"uuid":"subject-b"},"organization":{"uuid":"org-b"}}`
		case cloudPolicyURL:
			body = policy
		case claudeOrganizationURL + "org-b/skills/list-skills?include_wiggle_skills=true":
			body = `{"skills":[{"id":"enabled","display_name":"Fixture","enabled":true,"owner":{"email":"hidden"},"hooks":{"shell":"hidden"}},{"id":"restricted","enabled":true,"disable_model_invocation":true},{"id":"disabled","enabled":false}]}`
			if revokeAfterList {
				delete(grants[0].Accounts, "b")
			}
		case claudeOrganizationURL + "org-b/skills/enabled/download":
			downloads++
			body = string(makeSkillArchive(t, map[string]string{"fixture/SKILL.md": "Test manifest", "fixture/docs/reference.md": "supporting file", "outside.json": "hidden"}))
		default:
			t.Fatal("unexpected provider endpoint")
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	args := func(id string) map[string]json.RawMessage {
		raw, _ := json.Marshal(id)
		return map[string]json.RawMessage{"skill_id": raw}
	}
	if _, err := gateway.invoke(ctx, "lister", reads[0], args("enabled")); err == nil || calls != 0 {
		t.Fatal("list grant authorized a manifest read")
	}
	if _, err := gateway.invoke(ctx, "reader", reads[0], args("../enabled")); err == nil || calls != 0 {
		t.Fatal("invalid skill identifier reached the provider")
	}
	if raw, err := gateway.invoke(ctx, "lister", lists[0], nil); err != nil ||
		ojson.GetBytes(raw, "structuredContent.skills.0.display_name").String() != "Fixture" || bytes.Contains(raw, []byte("hidden")) {
		t.Fatalf("skill inventory did not return allowed metadata: %v", err)
	}
	for _, id := range []string{"restricted", "disabled", "foreign"} {
		if _, err := gateway.invoke(ctx, "reader", reads[0], args(id)); err == nil {
			t.Fatalf("unavailable skill %q was allowed", id)
		}
	}
	policy = `{"restrictions":{"allow_account_skills_sync":{"allowed":false}},"compliance_taints":[]}`
	before := calls
	if _, err := gateway.invoke(ctx, "reader", reads[0], args("enabled")); err == nil || calls != before+2 || downloads != 0 {
		t.Fatal("organization policy denial reached inventory or download")
	}
	policy = `{"restrictions":{},"compliance_taints":[]}`
	if raw, err := gateway.invoke(ctx, "reader", reads[0], args("enabled")); err != nil ||
		ojson.GetBytes(raw, "structuredContent.manifest").String() != "Test manifest" || bytes.Contains(raw, []byte("hidden")) {
		t.Fatalf("manifest did not return the vetted document: %v", err)
	}
	before = calls
	fileArgs := args("enabled")
	fileArgs["path"] = json.RawMessage(`"docs/reference.md"`)
	if _, err := gateway.invoke(ctx, "reader", files[0], fileArgs); err == nil || calls != before {
		t.Fatal("manifest grant permitted reading a supporting file")
	}
	if _, err := gateway.invoke(ctx, "files", reads[0], args("enabled")); err == nil || calls != before {
		t.Fatal("supporting file grant permitted reading the root manifest tool")
	}
	if raw, err := gateway.invoke(ctx, "files", files[0], args("enabled")); err != nil ||
		ojson.GetBytes(raw, "structuredContent.files.0.path").String() != "docs/reference.md" ||
		len(ojson.GetBytes(raw, "structuredContent.files").Array()) != 1 || bytes.Contains(raw, []byte("hidden")) {
		t.Fatalf("supporting file inventory exposed the wrong archive entries: %v", err)
	}
	if raw, err := gateway.invoke(ctx, "files", files[0], fileArgs); err != nil ||
		ojson.GetBytes(raw, "structuredContent.text").String() != "supporting file" {
		t.Fatalf("supporting file tool did not return the selected file: %v", err)
	}

	revokeAfterList = true
	if _, err := gateway.invoke(ctx, "reader", reads[0], args("enabled")); err == nil || downloads != 3 {
		t.Fatal("revocation during inventory reached the download")
	}
}

func TestClaudeSkillManifestArchiveSelection(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"parent path":     {"../SKILL.md": "hidden"},
		"duplicate roots": {"one/SKILL.md": "a", "two/SKILL.md": "b"},
		"nested support":  {"one/references/SKILL.md": "a"},
		"too large":       {"SKILL.md": strings.Repeat("x", maxSkillManifestBytes+1)},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := accountSkillManifest(makeSkillArchive(t, files)); err == nil {
				t.Fatal("unsupported archive returned a manifest")
			}
		})
	}
}

func makeSkillArchive(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	archive := zip.NewWriter(&buf)
	for name, content := range files {
		entry, err := archive.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = io.WriteString(entry, content); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}
