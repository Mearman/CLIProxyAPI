package management

import (
	"context"
	"os"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/claude"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// The second sign-in meets a file that already carries a stamp, which must not win.
func TestSaveTokenRecordWritesANewSignInStampEveryTime(t *testing.T) {
	h := NewHandler(&config.Config{AuthDir: t.TempDir()}, "", nil)
	var stamps []any
	for range 2 {
		record := &coreauth.Auth{
			ID: "claude.json", FileName: "claude.json", Provider: "claude",
			Storage:  &claude.ClaudeTokenStorage{Type: "claude", AccessToken: "token"},
			Metadata: map[string]any{"email": "user@example.com"},
		}
		path, err := h.saveTokenRecord(context.Background(), record)
		if err != nil {
			t.Fatalf("saveTokenRecord() error = %v", err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("ReadFile() error = %v", err)
		}
		var saved map[string]any
		if err := json.Unmarshal(data, &saved); err != nil {
			t.Fatalf("Unmarshal() error = %v", err)
		}
		stamps = append(stamps, saved[coreauth.MetadataSignedInAt])
	}
	if stamps[0] == nil || stamps[0] == stamps[1] {
		t.Fatalf("stamps = %v, want a new one for each sign-in", stamps)
	}
}
