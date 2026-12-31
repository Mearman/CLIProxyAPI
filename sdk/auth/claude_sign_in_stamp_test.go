package auth

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/MoeForge/moego/json"
	claudeauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth/claude"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// A refresh rotates both tokens, so the sign-in stamp is all that tells it from a new sign-in.
func TestClaudeRefreshKeepsTheSignInStampInTheFile(t *testing.T) {
	store := NewFileTokenStore()
	store.SetBaseDir(t.TempDir())
	auth := &cliproxyauth.Auth{ID: "claude.json", FileName: "claude.json", Provider: "claude", Metadata: map[string]any{"type": "claude", "access_token": "old", "refresh_token": "refresh-old"}}
	cliproxyauth.StampSignIn(auth)
	stamp := auth.Metadata[cliproxyauth.MetadataSignedInAt]

	refreshed, err := RefreshClaude(context.Background(), &config.Config{}, auth, nil, func(context.Context, *cliproxyauth.Auth, string) (*claudeauth.ClaudeTokenData, error) {
		return &claudeauth.ClaudeTokenData{AccessToken: "new", RefreshToken: "refresh-new"}, nil
	})
	if err != nil {
		t.Fatalf("RefreshClaude() error = %v", err)
	}
	path, err := store.Save(context.Background(), refreshed)
	if err != nil {
		t.Fatalf("Save() error = %v", err)
	}
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	var saved map[string]any
	if err := json.Unmarshal(data, &saved); err != nil {
		t.Fatalf("Unmarshal() error = %v", err)
	}
	if saved["access_token"] != "new" || saved[cliproxyauth.MetadataSignedInAt] != stamp {
		t.Fatalf("access_token = %v, signed_in_at = %v, want new and %v", saved["access_token"], saved[cliproxyauth.MetadataSignedInAt], stamp)
	}
}
