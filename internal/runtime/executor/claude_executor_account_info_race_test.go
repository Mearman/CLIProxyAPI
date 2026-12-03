package executor

import (
	"sync"
	"testing"

	claudeauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth/claude"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor/helps"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// Auth.AccountInfo reads the OAuth email from Auth.Metadata, so the Claude
// request-log identity must read it under the metadata lock like every other
// access. An OAuth credential with no api_key attribute makes AccountInfo reach
// the metadata, so under -race an unlocked read is reported on every run.
func TestClaudeAuthLogIdentityReadsMetadataUnderLock(t *testing.T) {
	auth := &cliproxyauth.Auth{
		ID:       "claude-race-account-info",
		Provider: "claude",
		Metadata: map[string]any{"access_token": "sk-ant-oat-account-info-probe", "email": "user@example.com"},
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		claudeauth.StoreMetadataString(&auth.Metadata, "account_uuid", "ffffffff-ffff-4fff-8fff-ffffffffffff")
	}()
	go func() {
		defer wg.Done()
		_, _, _, _ = claudeAuthLogIdentity(auth)
	}()
	wg.Wait()
}

// ClaudeAccountInfo must report exactly what Auth.AccountInfo reports; it only
// changes how the metadata is read.
func TestClaudeAccountInfoMatchesAccountInfo(t *testing.T) {
	for _, tc := range []struct {
		name string
		auth *cliproxyauth.Auth
	}{
		{"nil auth", nil},
		{"empty", &cliproxyauth.Auth{}},
		{"api_key attribute", &cliproxyauth.Auth{Attributes: map[string]string{"api_key": "sk-ant-api03-x"}}},
		{"oauth email", &cliproxyauth.Auth{Metadata: map[string]any{"access_token": "sk-ant-oat-x", "email": " user@example.com "}}},
		{"oauth without email", &cliproxyauth.Auth{Metadata: map[string]any{"access_token": "sk-ant-oat-x"}}},
		{"oauth service account", &cliproxyauth.Auth{Metadata: map[string]any{"access_token": "sk-ant-oat-x", "service_account": map[string]any{"client_email": "sa@example.com"}}}},
		{"non-string email", &cliproxyauth.Auth{Metadata: map[string]any{"access_token": "sk-ant-oat-x", "email": 1}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotType, gotValue := helps.ClaudeAccountInfo(tc.auth)
			wantType, wantValue := tc.auth.AccountInfo()
			if gotType != wantType || gotValue != wantValue {
				t.Fatalf("ClaudeAccountInfo() = (%q, %q), want AccountInfo() (%q, %q)", gotType, gotValue, wantType, wantValue)
			}
		})
	}
}
