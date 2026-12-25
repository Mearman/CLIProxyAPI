package cliproxy

import (
	"context"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/remotemcp"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// A remote MCP sign-in is a tool credential: it must never become a model-serving candidate.
func TestRemoteMCPAccountPublishesNoModels(t *testing.T) {
	service := &Service{cfg: &config.Config{}, coreManager: coreauth.NewManager(nil, nil, nil)}
	auth := &coreauth.Auth{ID: "mcp-publishes-nothing.json", Provider: remotemcp.Provider, Metadata: map[string]any{"type": remotemcp.Provider, "email": "e"}}
	if _, err := service.coreManager.Register(context.Background(), auth); err != nil {
		t.Fatal(err)
	}
	service.registerModelsForAuth(context.Background(), auth)
	if models := GlobalModelRegistry().GetModelsForClient(auth.ID); len(models) != 0 {
		t.Fatalf("published %d models", len(models))
	}
}
