package claudeconnectors

import (
	"context"
	"strings"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/mcpgateway"
)

func TestConnectorCallGate(t *testing.T) {
	shell := func(script string) []string { return []string{"/bin/sh", "-c", script} }
	// Denies only when the payload names the tool, the arguments and the session, so an allow shows what the gate was sent.
	denyBare := shell(`input=$(cat); case "$input" in *'"hook_event_name":"PreToolUse"'*'"session_id":"session-1"'*'#12'*'"tool_name":"send"'*) echo '{"hookSpecificOutput":{"permissionDecision":"deny","permissionDecisionReason":"bare reference"}}';; esac`)
	cases := []struct {
		name     string
		gate     []string
		readOnly bool
		text     string
		refusal  string
	}{
		{name: "no gate configured", text: "#12"},
		{name: "silent allow", gate: denyBare, text: "linked"},
		{name: "json deny", gate: denyBare, text: "#12", refusal: "bare reference"},
		{name: "ask is refused", gate: shell(`echo '{"hookSpecificOutput":{"permissionDecision":"ask","permissionDecisionReason":"confirm first"}}'`), text: "x", refusal: "confirm first"},
		{name: "block decision", gate: shell(`echo '{"decision":"block","reason":"blocked"}'`), text: "x", refusal: "blocked"},
		{name: "exit 2", gate: shell(`echo refused-on-stderr >&2; exit 2`), text: "x", refusal: "refused-on-stderr"},
		{name: "gate fails", gate: shell(`exit 1`), text: "x", refusal: "could not be checked"},
		{name: "gate missing", gate: []string{"/nonexistent/gate"}, text: "x", refusal: "could not be checked"},
		{name: "unreadable answer", gate: shell(`echo not-json`), text: "x", refusal: "could not be checked"},
		{name: "read-only tool is not gated", gate: shell(`exit 2`), readOnly: true, text: "x"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			tool := mcpgateway.BoundTool{Call: func(context.Context, map[string]json.RawMessage) (json.RawMessage, error) {
				calls++
				return json.RawMessage(`{"content":[{"type":"text","text":"sent"}]}`), nil
			}}
			tool.Name = "send"
			if tc.readOnly {
				tool.Annotations = json.RawMessage(`{"readOnlyHint":true}`)
			}
			local := &LocalTools{gate: tc.gate, targets: map[string]mcpgateway.BoundTool{"send": tool}}
			local.SetCaller(Caller{Session: "session-1", Agent: "main"})
			ctx := TrackWireTools(context.Background())
			ObserveWireTools(ctx, ojson.NewDocString(`{"tools":[{"name":"send"}]}`), true, nil)
			response := []byte(`{"stop_reason":"tool_use","content":[{"type":"tool_use","id":"toolu_1","name":"send","input":{"message":"` + tc.text + `"}}]}`)
			turn, err := local.Resolve(ctx, []byte(`{"messages":[]}`), response, true)
			if err != nil {
				t.Fatal(err)
			}
			result := ojson.GetBytes(turn.Continue, "messages.1.content.0")
			if tc.refusal == "" {
				if calls != 1 || result.Get("is_error").Bool() {
					t.Fatalf("calls = %d, result = %s", calls, result.Raw)
				}
				return
			}
			if calls != 0 || !result.Get("is_error").Bool() || !strings.Contains(result.Get("content").String(), tc.refusal) {
				t.Fatalf("calls = %d, result = %s", calls, result.Raw)
			}
		})
	}
}
