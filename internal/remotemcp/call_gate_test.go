package remotemcp

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/MoeForge/moego/ojson"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
)

func TestDirectMCPCallGate(t *testing.T) {
	const send = "mcp__cliproxy__gmail_send_message"
	f := newFakeGoogle(t)
	g, cfg := testGateway(t, f, map[string][]string{"work": {"mcp.gmail"}})
	bind(g, "key")
	native := coreusage.WithAccessProvider(coreusage.WithAPIKey(context.Background(), "key"), "config-inline")
	fingerprint := fmt.Sprintf("mcp-key-sha256:%x", sha256.Sum256([]byte("key")))
	command := fmt.Sprintf(`input=$(cat)
case "$input" in
	*'"agent_id":"mcp"'*'"session_id":"%s"'*'"to":"allowed"'*'"tool_name":"%s"'*) exit 0 ;;
	*) echo "gate denied the call" >&2; exit 2 ;;
esac`, fingerprint, send)
	cfg.ConnectorCallGate = []string{"/bin/sh", "-c", command}

	for _, tc := range []struct {
		name, tool, args, refusal string
		ctx                       context.Context
	}{
		{"read without caller", searchTool, "{}", "", context.Background()},
		{"write with trusted caller", send, `{"to":"allowed"}`, "", native},
		{"gate denial", send, `{"to":"denied"}`, "gate denied the call", native},
		{"headers alone", send, `{"to":"allowed"}`, "trusted caller", context.Background()},
		{"wrong native principal", send, `{"to":"allowed"}`, "trusted caller", coreusage.WithAPIKey(native, "other")},
		{"non-native provider", send, `{"to":"allowed"}`, "trusted caller", coreusage.WithAccessProvider(native, "external")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequestWithContext(tc.ctx, http.MethodPost, ClientPath,
				strings.NewReader(fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, tc.tool, tc.args)))
			req.Header.Set("Authorization", "Bearer key")
			req.Header.Set("X-Claude-Code-Session-Id", "spoofed-session")
			req.Header.Set("X-Claude-Code-Agent-Id", "spoofed-agent")
			before := f.requests.Load()
			w := httptest.NewRecorder()
			g.ServeClient(w, req, "key")
			reply := ojson.ParseBytes(w.Body.Bytes())
			if tc.refusal == "" {
				if !reply.Get("result.content.0.text").Exists() || f.requests.Load() == before {
					t.Fatalf("expected upstream result, got %s", reply.Raw)
				}
			} else if !strings.Contains(reply.Get("error.message").String(), tc.refusal) || f.requests.Load() != before {
				t.Fatalf("expected %q without upstream dispatch, got %s", tc.refusal, reply.Raw)
			}
		})
	}
}

func TestSharedMCPToolWithMixedAnnotationsIsGated(t *testing.T) {
	f := newFakeGoogle(t)
	f.workSearchMayWrite.Store(true)
	g, cfg := testGateway(t, f, map[string][]string{"personal": {"mcp.gmail"}, "work": {"mcp.gmail"}})
	cfg.ConnectorCallGate = []string{"/bin/sh", "-c", "echo shared-tool-denied >&2; exit 2"}
	bind(g, "key")

	ctx := coreusage.WithAccessProvider(coreusage.WithAPIKey(context.Background(), "key"), "config-inline")
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, ClientPath, strings.NewReader(fmt.Sprintf(
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":{"account":"work"}}}`, searchTool)))
	before := f.requests.Load()
	w := httptest.NewRecorder()
	g.ServeClient(w, req, "key")
	reply := ojson.ParseBytes(w.Body.Bytes())
	if !strings.Contains(reply.Get("error.message").String(), "shared-tool-denied") || f.requests.Load() != before {
		t.Fatalf("the first account's annotation exempted a shared tool from the gate: %s", reply.Raw)
	}
}
