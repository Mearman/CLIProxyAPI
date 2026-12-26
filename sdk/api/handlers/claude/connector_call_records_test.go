package claude

import (
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/translator/common"
)

// Claude Code fails a stream that sends an input delta for an mcp_tool_use, so a record's input comes with its start.
func TestRecordedCallIsStreamedWithoutAnInputDelta(t *testing.T) {
	var wire []byte
	for _, raw := range []string{
		`{"type":"message_start","message":{"id":"msg","content":[]}}`,
		`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
		`{"type":"content_block_stop","index":0}`,
		`{"type":"message_delta","delta":{"stop_reason":"end_turn"}}`,
		`{"type":"message_stop"}`,
	} {
		wire = common.AppendSSEEventString(wire, ojson.Get(raw, "type").String(), raw, 2)
	}
	public, err := withCarriedStream(wire, []json.RawMessage{
		json.RawMessage(`{"type":"mcp_tool_use","id":"mcptoolu_w","name":"send","server_name":"cliproxy","input":{"to":"C1"}}`),
		json.RawMessage(`{"type":"mcp_tool_result","tool_use_id":"mcptoolu_w","is_error":false,"content":[]}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	frames, _, err := parseConnectorStream(public, func(string) bool { return false }, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, frame := range frames {
		event := ojson.ParseBytes(frame)
		if event.Get("type").String() == "content_block_delta" {
			t.Fatalf("a record was streamed in deltas: %s", frame)
		}
		if event.Get("content_block.type").String() == "mcp_tool_use" && event.Get("content_block.input.to").String() != "C1" {
			t.Fatalf("a record lost its input: %s", frame)
		}
	}
}
