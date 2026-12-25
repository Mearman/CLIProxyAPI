package claude

import (
	"bytes"
	"strings"
	"testing"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/claudeconnectors"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/translator/common"
)

func TestConnectorStreamKeepsClientToolAndReindexesAfterInternalCall(t *testing.T) {
	var wire []byte
	for _, raw := range []string{
		`{"type":"message_start","message":{"id":"msg_mixed","content":[]}}`,
		`{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"internal","name":"connector_tool","input":{}}}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"query\":"}}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"\"test\"}"}}`,
		`{"type":"content_block_stop","index":0}`,
		`{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"external","name":"Bash","input":{}}}`,
		`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"command\":\"pwd\"}"}}`,
		`{"type":"content_block_stop","index":1}`,
		`{"type":"message_delta","delta":{"stop_reason":"tool_use","stop_sequence":null}}`,
		`{"type":"message_stop"}`,
	} {
		wire = common.AppendSSEEventString(wire, ojson.Get(raw, "type").String(), raw, 2)
	}
	owns := func(name string) bool { return name == "connector_tool" }
	frames, reply, err := parseConnectorStream(wire, owns, false)
	if err != nil || ojson.GetBytes(reply, "content.0.input.query").String() != "test" {
		t.Fatalf("did not reconstruct the streamed connector arguments: %v", err)
	}
	turn := claudeconnectors.LocalTurn{Hidden: map[string]bool{"internal": true}}
	public := publicConnectorStream(frames, turn)
	if !bytes.Contains(public, []byte(`"id":"external"`)) ||
		!bytes.Contains(public, []byte(`"index":0,"content_block":{"type":"tool_use","id":"external"`)) ||
		bytes.Contains(public, []byte(`"id":"internal"`)) ||
		bytes.Contains(public, []byte(`"index":1`)) {
		t.Fatalf("public stream did not preserve only the reindexed external tool: %s", public)
	}
	cut := strings.Index(string(wire), "event: message_stop")
	if _, _, err = parseConnectorStream(wire[:cut], owns, false); err == nil {
		t.Fatal("accepted incomplete stream containing a connector call")
	}
}

func TestConnectorStreamHandlesEmptyToolInputDelta(t *testing.T) {
	var wire []byte
	for _, raw := range []string{
		`{"type":"message_start","message":{"id":"msg_empty","content":[]}}`,
		`{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"internal","name":"connector_tool","input":{}}}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":""}}`,
		`{"type":"content_block_stop","index":0}`,
		`{"type":"message_delta","delta":{"stop_reason":"tool_use"}}`,
		`{"type":"message_stop"}`,
	} {
		wire = common.AppendSSEEventString(wire, ojson.Get(raw, "type").String(), raw, 2)
	}
	_, reply, err := parseConnectorStream(wire, func(name string) bool { return name == "connector_tool" }, false)
	if err != nil || ojson.GetBytes(reply, "content.0.input").Raw != "{}" {
		t.Fatalf("empty input delta did not preserve the starter input object: %v", err)
	}
}
