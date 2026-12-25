package claudeconnectors

import (
	"context"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/mcpgateway"
)

// A round continued inside the proxy, followed by a response that calls only the client's own tool, must still be in the history of the next request: without it the model cannot see that it ran the connector tool and runs it again.
func TestKeptRoundsAreRestoredAfterAClientToolTurn(t *testing.T) {
	gateway := &Gateway{mixed: map[[32]byte]mixedTurn{}}
	newLocal := func() *LocalTools {
		return &LocalTools{gateway: gateway, principal: "p", targets: map[string]mcpgateway.BoundTool{"connector": {
			Authorized: func() bool { return true },
			Call: func(context.Context, map[string]json.RawMessage) (json.RawMessage, error) {
				return json.RawMessage(`{"content":[{"type":"text","text":"found"}]}`), nil
			},
		}}}
	}
	ctx := TrackWireTools(context.Background())
	first := newLocal()
	payload := []byte(`{"messages":[{"role":"user","content":"go"}]}`)
	turn, err := first.Resolve(ctx, payload, []byte(`{"stop_reason":"tool_use","content":[{"type":"tool_use","id":"hidden","name":"connector","input":{}}]}`), true)
	if err != nil || turn.Continue == nil {
		t.Fatalf("round was not continued: %v", err)
	}
	if _, err = first.Resolve(ctx, turn.Continue, []byte(`{"stop_reason":"tool_use","content":[{"type":"tool_use","id":"client","name":"settle","input":{}}]}`), true); err != nil {
		t.Fatal(err)
	}
	next := ojson.NewDoc([]byte(`{"messages":[{"role":"user","content":"go"},{"role":"assistant","content":[{"type":"tool_use","id":"client","name":"settle","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"client","content":"ok"}]}]}`))
	newLocal().restoreMixed(next)
	var ids []string
	for _, message := range next.Get("messages").Array() {
		for _, block := range message.Get("content").Array() {
			if block.Get("type").String() == "" {
				continue
			}
			ids = append(ids, block.Get("type").String()+":"+block.Get("id").String()+block.Get("tool_use_id").String())
		}
	}
	want := []string{"tool_use:hidden", "tool_result:hidden", "tool_use:client", "tool_result:client"}
	if len(ids) != len(want) {
		t.Fatalf("history holds %v, want %v", ids, want)
	}
	for i := range want {
		if ids[i] != want[i] {
			t.Fatalf("history holds %v, want %v", ids, want)
		}
	}
}
