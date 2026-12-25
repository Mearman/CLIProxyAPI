package claudeconnectors

import (
	"context"
	"strings"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/mcpgateway"
)

func blockKinds(payload []byte) string {
	var kinds []string
	for _, message := range ojson.GetBytes(payload, "messages").Array() {
		for _, block := range message.Get("content").Array() {
			kinds = append(kinds, block.Get("type").String())
		}
	}
	return strings.Join(kinds, " ")
}

func TestRepairOrphanServerResults(t *testing.T) {
	for _, kind := range []string{"tool_search_tool_result", "web_search_tool_result", "web_fetch_tool_result", "code_execution_tool_result",
		"bash_code_execution_tool_result", "text_editor_code_execution_tool_result", "advisor_tool_result"} {
		payload := []byte(`{"messages":[{"role":"assistant","content":[{"type":"` + kind + `","tool_use_id":"srvtoolu_a","content":{}}]}]}`)
		repaired := RepairOrphanServerResults(payload)
		if got := blockKinds(repaired); got != "server_tool_use "+kind {
			t.Errorf("%s: %q", kind, got)
		}
		if got := ojson.GetBytes(repaired, "messages.0.content.0.name").String(); !strings.HasPrefix(kind, strings.TrimSuffix(got, "_bm25")) {
			t.Errorf("%s: restored call named %q", kind, got)
		}
	}
	unknown := []byte(`{"messages":[{"role":"assistant","content":[{"type":"mcp_tool_result","tool_use_id":"x"},{"type":"text","text":"a"}]}]}`)
	if got := blockKinds(RepairOrphanServerResults(unknown)); got != "text" {
		t.Errorf("unreconstructable result kept: %q", got)
	}
	// The API answers a call made beside a client tool in the following response.
	split := []byte(`{"messages":[{"role":"assistant","content":[{"type":"server_tool_use","id":"srvtoolu_a"},{"type":"tool_use","id":"b"}]},` +
		`{"role":"user","content":[{"type":"tool_result","tool_use_id":"b"}]},{"role":"assistant","content":[{"type":"tool_search_tool_result","tool_use_id":"srvtoolu_a"}]}]}`)
	if got := string(RepairOrphanServerResults(split)); got != string(split) {
		t.Errorf("changed a valid split history: %s", got)
	}
}

func TestContinuedRoundKeepsItsServerCall(t *testing.T) {
	content := []json.RawMessage{
		json.RawMessage(`{"type":"thinking"}`), json.RawMessage(`{"type":"server_tool_use","id":"srvtoolu_a"}`),
		json.RawMessage(`{"type":"tool_use","id":"b"}`),
	}
	kept := serverBlocks(content)
	if len(kept) != 1 || ojson.GetBytes(kept[0], "id").String() != "srvtoolu_a" {
		t.Fatalf("carried %s", kept)
	}
}

// A round the proxy continues by itself is never sent, so a server call still awaiting its result must be carried.
func TestResolveCarriesThePendingServerCall(t *testing.T) {
	local := &LocalTools{gateway: &Gateway{}, targets: map[string]mcpgateway.BoundTool{"connector": {
		Call: func(context.Context, map[string]json.RawMessage) (json.RawMessage, error) {
			return json.RawMessage(`{"content":[]}`), nil
		},
	}}}
	ctx := TrackWireTools(context.Background())
	response := []byte(`{"stop_reason":"tool_use","content":[{"type":"server_tool_use","id":"srvtoolu_a","name":"tool_search_tool_bm25","input":{}},{"type":"tool_use","id":"b","name":"connector","input":{}}]}`)
	turn, err := local.Resolve(ctx, []byte(`{"messages":[]}`), response, true)
	if err != nil || turn.Continue == nil {
		t.Fatalf("round was not continued: %v", err)
	}
	carried := local.Carried()
	if len(carried) != 1 || ojson.GetBytes(carried[0], "id").String() != "srvtoolu_a" {
		t.Fatalf("carried %s", carried)
	}
}
