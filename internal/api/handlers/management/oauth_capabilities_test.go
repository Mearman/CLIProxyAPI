package management

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/regexp"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func getOAuthCapabilities(t *testing.T, manager *coreauth.Manager) (oauthCapabilitiesResponse, string) {
	t.Helper()
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: t.TempDir()}, manager)
	rec := httptest.NewRecorder()
	ginCtx, _ := gin.CreateTestContext(rec)
	ginCtx.Request = httptest.NewRequest(http.MethodGet, "/v8/management/oauth-capabilities", nil)
	h.GetOAuthCapabilities(ginCtx)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", rec.Code, rec.Body.String())
	}
	var response oauthCapabilitiesResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return response, rec.Body.String()
}

func TestGetOAuthCapabilitiesReportsStoredIdentitiesWithoutCredentials(t *testing.T) {
	manager := coreauth.NewManager(nil, nil, nil)
	register := func(auth *coreauth.Auth) {
		t.Helper()
		if _, err := manager.Register(context.Background(), auth); err != nil {
			t.Fatalf("register %s: %v", auth.ID, err)
		}
	}
	register(&coreauth.Auth{ID: "claude-b", Provider: "claude", Label: "Max", Metadata: map[string]any{
		"account_uuid": "acc-b", "organization_uuid": "org-b", "access_token": "secret-access", "refresh_token": "secret-refresh",
	}})
	register(&coreauth.Auth{ID: "claude-a", Provider: "claude", Disabled: true, Metadata: map[string]any{
		"account_uuid": "acc-a", "organization_uuid": "org-a", "access_token": "secret-access",
	}})
	register(&coreauth.Auth{ID: "codex-a", Provider: "codex", Metadata: map[string]any{
		"email": "a@example.com", "account_id": "workspace-a", "access_token": "secret-access",
	}})
	register(&coreauth.Auth{ID: "claude-partial", Provider: "claude", Metadata: map[string]any{"account_uuid": "acc-only"}})
	register(&coreauth.Auth{ID: "gemini-a", Provider: "gemini", Metadata: map[string]any{"email": "a@example.com"}})

	response, body := getOAuthCapabilities(t, manager)
	if strings.Contains(body, "secret-") {
		t.Fatal("a credential reached the response")
	}
	var ids []string
	for _, account := range response.Accounts {
		ids = append(ids, account.Provider+":"+account.CredentialID+":"+account.Subject+":"+account.Organization+":"+strconv.FormatBool(account.Disabled))
	}
	want := "claude:claude-a:acc-a:org-a:true,claude:claude-b:acc-b:org-b:false,codex:codex-a:a@example.com:workspace-a:false"
	if got := strings.Join(ids, ","); got != want {
		t.Fatalf("accounts = %s, want %s", got, want)
	}
	if response.Accounts[1].Label != "Max" {
		t.Fatalf("label = %q", response.Accounts[1].Label)
	}
}

func TestOAuthCapabilityCatalogueIsOrderedAndComplete(t *testing.T) {
	response, _ := getOAuthCapabilities(t, nil)
	if len(response.Accounts) != 0 {
		t.Fatal("accounts must be an empty list without a manager")
	}
	seen := map[string]bool{}
	previous := ""
	for _, capability := range response.Capabilities {
		if capability.ID <= previous || seen[capability.ID] {
			t.Fatalf("capabilities are not sorted and unique at %q", capability.ID)
		}
		previous = capability.ID
		seen[capability.ID] = true
		if capability.Summary == "" || !slices.Contains([]string{"claude", "codex", "mcp"}, capability.Provider) ||
			!strings.HasPrefix(capability.ID, capability.Provider+".") {
			t.Fatalf("incomplete capability %+v", capability)
		}
		switch capability.Access {
		case "read", "write", "destructive":
		default:
			t.Fatalf("capability %q has access %q", capability.ID, capability.Access)
		}
	}
	for id, access := range map[string]string{
		"claude.cloud.sessions.list": "read", "claude.cloud.sessions.create": "write", "claude.cloud.sessions.delete": "destructive",
		"claude.cloud.environments.delete_shared": "destructive", "claude.artifacts.assets.delete": "destructive",
		"codex.account.usage": "read", "mcp.gmail.attachments.read": "read", "claude.account.skills.list": "read",
	} {
		found := false
		for _, capability := range response.Capabilities {
			if capability.ID == id {
				found = true
				if string(capability.Access) != access {
					t.Fatalf("%s access = %s, want %s", id, capability.Access, access)
				}
			}
		}
		if !found {
			t.Fatalf("%s is missing from the catalogue", id)
		}
	}
}

// TestOAuthCapabilityCatalogueCoversGrantNames fails when a package defines a grant name that the catalogue does not list,
// so the panel can never offer fewer capabilities than the proxy enforces.
func TestOAuthCapabilityCatalogueCoversGrantNames(t *testing.T) {
	response, _ := getOAuthCapabilities(t, nil)
	listed := map[string]bool{}
	for _, capability := range response.Capabilities {
		listed[capability.ID] = true
	}
	for _, pattern := range response.Patterns {
		listed[pattern.Prefix] = true
	}
	grantName := regexp.MustCompile(`^(claude\.(account|artifacts|cloud|voice|connectors)|codex\.(account|apps|cloud|workspace|realtime)|mcp\.gmail)(\.[a-z_-]+)*$`)
	for _, dir := range []string{"../../../claudeconnectors", "../../../client/codex/account", "../../../client/codex/live", "../../../remotemcp"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("no sources in %s: %v", dir, err)
		}
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			source, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := parser.ParseFile(token.NewFileSet(), file, source, 0)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(parsed, func(node ast.Node) bool {
				literal, ok := node.(*ast.BasicLit)
				if !ok || literal.Kind != token.STRING {
					return true
				}
				value, err := strconv.Unquote(literal.Value)
				if err != nil {
					return true
				}
				value = strings.TrimSuffix(value, "/")
				if grantName.MatchString(value) && !listed[value] {
					t.Errorf("%s names the grant %q, which the catalogue does not list", file, value)
				}
				return true
			})
		}
	}
}
