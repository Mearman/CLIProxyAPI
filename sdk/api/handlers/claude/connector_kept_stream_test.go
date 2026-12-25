package claude

import (
	"testing"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/translator/common"
)

// A streamed response that calls only the client's tool ends a turn whose earlier rounds the client never saw, so it has to reach Resolve, which keeps them.
func TestStreamAfterHiddenRoundsIsResolvedWithoutAConnectorCall(t *testing.T) {
	var wire []byte
	for _, raw := range []string{
		`{"type":"message_start","message":{"id":"msg_two","content":[]}}`,
		`{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"client","name":"Bash","input":{}}}`,
		`{"type":"content_block_stop","index":0}`,
		`{"type":"message_delta","delta":{"stop_reason":"tool_use"}}`,
		`{"type":"message_stop"}`,
	} {
		wire = common.AppendSSEEventString(wire, ojson.Get(raw, "type").String(), raw, 2)
	}
	owns := func(string) bool { return false }
	_, reply, err := parseConnectorStream(wire, owns, true)
	if err != nil || ojson.GetBytes(reply, "content.0.id").String() != "client" {
		t.Fatalf("the client tool call was not handed on for keeping: %v %s", err, reply)
	}
	if _, reply, err = parseConnectorStream(wire, owns, false); err != nil || reply != nil {
		t.Fatalf("a turn with nothing hidden was reassembled: %v %s", err, reply)
	}
}
