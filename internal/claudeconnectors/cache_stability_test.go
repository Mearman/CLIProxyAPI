package claudeconnectors

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/mcpgateway"
)

// Prompt caching matches identical prefixes
// (https://platform.claude.com/docs/en/build-with-claude/prompt-caching#what-invalidates-the-cache), so these tests
// compare bytes. The blocks use spacing, key order, number forms and characters that a re-encoding would change.
const (
	oddText     = `{"text":"<system-reminder> a & b \u00e9 </system-reminder>", "type":"text"}`
	oddThinking = `{"type":"thinking", "thinking":"<t>", "signature":"s+/="}`
	oddUse      = `{"type":"tool_use","id":"client","name":"Bash","input":{"z":1.50,"a":1e3,"c":"a && b > c"}}`
	marker      = `"cache_control":{"type":"ephemeral"}`
)

func repair(payload []byte) []byte { return RepairServerBlocks(ExpandCallRecords(payload)) }

// wantSamePrefix fails unless the later turn's history starts with the earlier turn's messages, byte for byte.
func wantSamePrefix(t *testing.T, earlier, later []byte) {
	t.Helper()
	first, second := ojson.GetBytes(earlier, "messages").Array(), ojson.GetBytes(later, "messages").Array()
	if len(second) < len(first) {
		t.Fatalf("the later turn has %d messages, the earlier %d", len(second), len(first))
	}
	for i := range first {
		if first[i].Raw != second[i].Raw {
			t.Fatalf("message %d changed between turns:\n%s\n%s", i, first[i].Raw, second[i].Raw)
		}
	}
}

func wantContains(t *testing.T, payload []byte, parts ...string) {
	t.Helper()
	for _, part := range parts {
		if !bytes.Contains(payload, []byte(part)) {
			t.Fatalf("%s is missing from %s", part, payload)
		}
	}
}

func TestRequestWithNothingToRepairIsForwardedUnchanged(t *testing.T) {
	payload := []byte(`{ "system" : [ {"type":"text","text":"<s>",` + marker + `} ], "tools":[], "messages" : [ ` +
		historyMessage("user", oddText) + `, ` + historyMessage("assistant", oddThinking, pendingCall, pendingResult, oddUse) + ` , ` +
		historyMessage("user", clientResult) + ` ] }`)
	if got := repair(payload); !bytes.Equal(got, payload) {
		t.Fatalf("the request changed:\n%s", got)
	}
}

func TestRepairKeepsEveryOtherByteAcrossTurns(t *testing.T) {
	record := `{"type":"mcp_tool_use","id":"mcptoolu_1","name":"send","server_name":"cliproxy","input":{"b":"<x>","a":1.0}}`
	outcome := `{"type":"mcp_tool_result","tool_use_id":"mcptoolu_1","content":[{"type":"text","text":"sent"}]}`
	for name, messages := range map[string][]string{
		"removed call": {historyMessage("user", oddText), historyMessage("assistant", oddThinking, oddUse, pendingCall),
			historyMessage("user", clientResult, oddText)},
		"restored call": {historyMessage("user", oddText), historyMessage("assistant", oddThinking, pendingResult, oddUse),
			historyMessage("user", clientResult)},
		"expanded record": {historyMessage("user", oddText), historyMessage("assistant", record, outcome, oddThinking, oddUse),
			historyMessage("user", clientResult)},
	} {
		t.Run(name, func(t *testing.T) {
			first := repair(history(messages...))
			wantContains(t, first, messages[0], messages[2], oddThinking, oddUse)
			later := append(messages, historyMessage("assistant", oddText), historyMessage("user", oddText))
			second := repair(history(later...))
			wantSamePrefix(t, first, second)
			wantContains(t, second, later[3], later[4])
			if again := repair(history(later...)); !bytes.Equal(again, second) {
				t.Fatalf("the repair is not deterministic:\n%s\n%s", second, again)
			}
		})
	}
}

// A call pending on one turn is answered on the next, so it is no longer at the end of the history.
func TestPendingCallKeepsItsBytesOnceAnswered(t *testing.T) {
	messages := []string{historyMessage("user", oddText), historyMessage("assistant", oddThinking, oddUse, pendingCall), historyMessage("user", clientResult)}
	first := repair(history(messages...))
	second := repair(history(append(messages, historyMessage("assistant", pendingResult, oddText), historyMessage("user", oddText))...))
	wantSamePrefix(t, first, second)
}

func TestRepairKeepsCacheMarkers(t *testing.T) {
	marked := func(block string) string { return strings.TrimSuffix(block, "}") + "," + marker + "}" }
	unknown := `{"type":"future_tool_result","tool_use_id":"srvtoolu_z","content":[]}`
	for name, messages := range map[string][]string{
		"removed call":          {historyMessage("assistant", someText, marked(pendingCall)), historyMessage("user", someText)},
		"removed result":        {historyMessage("assistant", marked(unknown), oddText)},
		"call after its result": {historyMessage("assistant", pendingResult), historyMessage("assistant", someText, marked(pendingCall))},
		"half a record": {historyMessage("assistant", oddText,
			marked(`{"type":"mcp_tool_use","id":"mcptoolu_1","name":"send","server_name":"cliproxy","input":{}}`))},
		"record": {historyMessage("assistant",
			marked(`{"type":"mcp_tool_use","id":"mcptoolu_1","name":"send","server_name":"cliproxy","input":{}}`),
			marked(`{"type":"mcp_tool_result","tool_use_id":"mcptoolu_1","content":[]}`))},
	} {
		t.Run(name, func(t *testing.T) {
			payload := history(messages...)
			got := repair(payload)
			if want := bytes.Count(payload, []byte(marker)); bytes.Count(got, []byte(marker)) != want {
				t.Fatalf("want %d cache markers in %s", want, got)
			}
		})
	}
}

func TestRestoredTurnKeepsItsBytesAndCacheMarkers(t *testing.T) {
	gateway := &Gateway{mixed: map[[32]byte]mixedTurn{}}
	newLocal := func() *LocalTools {
		return &LocalTools{gateway: gateway, principal: "p", targets: map[string]mcpgateway.BoundTool{"connector": {
			Authorized: func() bool { return true },
			Call: func(context.Context, map[string]json.RawMessage) (json.RawMessage, error) {
				return json.RawMessage(`{"content":[{"type":"text","text":"<found>"}]}`), nil
			},
		}}}
	}
	response := `{"stop_reason":"tool_use","content":[` + oddThinking + `,{"type":"tool_use","id":"hidden","name":"connector","input":{}},` + oddUse + `]}`
	if _, err := newLocal().Resolve(TrackWireTools(context.Background()), history(historyMessage("user", oddText)), []byte(response), true); err != nil {
		t.Fatal(err)
	}
	restore := func(messages ...string) []byte {
		doc := ojson.NewDoc(history(messages...))
		newLocal().restoreMixed(doc)
		return doc.Bytes()
	}
	marked := strings.TrimSuffix(oddUse, "}") + "," + marker + "}"
	messages := []string{historyMessage("user", oddText), historyMessage("assistant", oddThinking, oddUse), historyMessage("user", clientResult)}
	first := restore(messages...)
	wantContains(t, first, messages[0], oddThinking, oddUse)
	wantSamePrefix(t, first, restore(append(messages, historyMessage("assistant", oddText), historyMessage("user", oddText))...))
	messages[1] = historyMessage("assistant", oddThinking, marked)
	wantContains(t, restore(messages...), marked)
}

// A kept turn holding a pending search goes through every repair as the search is left open, answered, and followed by
// text from the user.
func TestKeptSearchKeepsItsBytesThroughEveryRepair(t *testing.T) {
	gateway := &Gateway{mixed: map[[32]byte]mixedTurn{}}
	local := &LocalTools{gateway: gateway, principal: "p", targets: map[string]mcpgateway.BoundTool{"connector": {
		Authorized: func() bool { return true },
		Call: func(context.Context, map[string]json.RawMessage) (json.RawMessage, error) {
			return json.RawMessage(`{"content":[{"type":"text","text":"found"}]}`), nil
		},
	}}}
	response := `{"stop_reason":"tool_use","content":[` + oddThinking + `,{"type":"tool_use","id":"hidden","name":"connector","input":{}},` + oddUse + `,` + pendingCall + `]}`
	if _, err := local.Resolve(TrackWireTools(context.Background()), history(historyMessage("user", oddText)), []byte(response), true); err != nil {
		t.Fatal(err)
	}
	// The client drops the unanswered search from what it keeps.
	messages := []string{historyMessage("user", oddText), historyMessage("assistant", oddThinking, oddUse), historyMessage("user", clientResult)}
	turn := func(extra ...string) []byte {
		doc := ojson.NewDoc(history(append(messages, extra...)...))
		local.restoreMixed(doc)
		return repair(doc.Bytes())
	}
	open := turn()
	wantContains(t, open, pendingCall)
	answered := turn(historyMessage("assistant", pendingResult, oddText), historyMessage("user", oddText))
	wantSamePrefix(t, open, answered)
	later := turn(historyMessage("assistant", pendingResult, oddText), historyMessage("user", oddText),
		historyMessage("assistant", oddText), historyMessage("user", oddText))
	wantSamePrefix(t, answered, later)
}
