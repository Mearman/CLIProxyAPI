package claudeconnectors

import (
	"context"
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// The API refuses a history that refers to a tool the request no longer defines.
func TestPrepareLocalDropsReferencesToMissingRemoteTools(t *testing.T) {
	manager := coreauth.NewManager(nil, nil, nil)
	gateway := New(manager, func() *config.SDKConfig { return &config.SDKConfig{} })
	payload := `{"tools":[{"name":"mcp__cliproxy__kept"}],"messages":[` +
		`{"role":"assistant","content":[{"type":"tool_search_tool_result","tool_use_id":"s","content":{"type":"tool_search_tool_search_result","tool_references":[` +
		`{"type":"tool_reference","tool_name":"mcp__cliproxy__gone"},{"type":"tool_reference","tool_name":"mcp__cliproxy__kept"},{"type":"tool_reference","tool_name":"client_tool"}]}}]},` +
		`{"role":"user","content":[{"type":"tool_result","tool_use_id":"t","content":[{"type":"tool_reference","tool_name":"mcp__cliproxy__gone"}]}]}]}`
	prepared, _ := gateway.PrepareLocal(context.Background(), "key", []byte(payload))
	got := string(prepared)
	if strings.Contains(got, "mcp__cliproxy__gone") || !strings.Contains(got, `"tool_name":"mcp__cliproxy__kept"`) || !strings.Contains(got, "client_tool") {
		t.Fatalf("request = %s", got)
	}
}
