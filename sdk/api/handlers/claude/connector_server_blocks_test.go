package claude

import (
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/translator/common"
)

func TestCarriedServerCallPrecedesItsResultInTheClientStream(t *testing.T) {
	var wire []byte
	for _, raw := range []string{
		`{"type":"message_start","message":{"id":"msg_two","content":[]}}`,
		`{"type":"content_block_start","index":0,"content_block":{"type":"tool_search_tool_result","tool_use_id":"srvtoolu_a","content":{}}}`,
		`{"type":"content_block_stop","index":0}`,
		`{"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}`,
		`{"type":"content_block_stop","index":1}`,
		`{"type":"message_delta","delta":{"stop_reason":"end_turn"}}`,
		`{"type":"message_stop"}`,
	} {
		wire = common.AppendSSEEventString(wire, ojson.Get(raw, "type").String(), raw, 2)
	}
	carried := []json.RawMessage{json.RawMessage(`{"type":"server_tool_use","id":"srvtoolu_a","name":"tool_search_tool_bm25","input":{"query":"mail"}}`)}
	public, err := withCarriedStream(wire, carried)
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	var query string
	frames, _, err := parseConnectorStream(public, func(string) bool { return false }, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, frame := range frames {
		event := ojson.ParseBytes(frame)
		switch event.Get("type").String() {
		case "content_block_start":
			if int(event.Get("index").Int()) != len(kinds) {
				t.Fatalf("block indexes are not sequential: %s", public)
			}
			kinds = append(kinds, event.Get("content_block.type").String())
		case "content_block_delta":
			query += event.Get("delta.partial_json").String()
		}
	}
	if len(kinds) != 3 || kinds[0] != "server_tool_use" || kinds[1] != "tool_search_tool_result" || ojson.Get(query, "query").String() != "mail" {
		t.Fatalf("client stream lost the server call: %v %q", kinds, query)
	}
}
