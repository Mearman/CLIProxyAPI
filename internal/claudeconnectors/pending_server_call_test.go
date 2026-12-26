package claudeconnectors

import (
	"context"
	"strings"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/mcpgateway"
)

const (
	pendingCall   = `{"type":"server_tool_use","id":"srvtoolu_a","name":"tool_search_tool_bm25","input":{"query":"mail"}}`
	pendingResult = `{"type":"tool_search_tool_result","tool_use_id":"srvtoolu_a","content":{"type":"tool_search_tool_search_result","tool_references":[]}}`
	clientCall    = `{"type":"tool_use","id":"client","name":"Bash","input":{}}`
	clientResult  = `{"type":"tool_result","tool_use_id":"client","content":"ok"}`
	someText      = `{"type":"text","text":"note"}`
)

func historyMessage(role string, blocks ...string) string {
	return `{"role":"` + role + `","content":[` + strings.Join(blocks, ",") + `]}`
}

func history(messages ...string) []byte {
	return []byte(`{"messages":[` + strings.Join(messages, ",") + `]}`)
}

// messageKinds lists the block types of each message, with messages separated by "|".
func messageKinds(payload []byte) string {
	var messages []string
	for _, message := range ojson.GetBytes(payload, "messages").Array() {
		var kinds []string
		for _, block := range message.Get("content").Array() {
			kinds = append(kinds, block.Get("type").String())
		}
		messages = append(messages, strings.Join(kinds, " "))
	}
	return strings.Join(messages, "|")
}

// One response calls a connector tool, client tools and the API's tool search. The client drops the unanswered search
// itself and adds text after its results, which ends the turn, so the kept turn must not bring the search back.
func TestKeptTurnDoesNotReplayAnUnansweredServerCall(t *testing.T) {
	gateway := &Gateway{mixed: map[[32]byte]mixedTurn{}}
	newLocal := func() *LocalTools {
		return &LocalTools{gateway: gateway, principal: "p", targets: map[string]mcpgateway.BoundTool{"connector": {
			Authorized: func() bool { return true },
			Call: func(context.Context, map[string]json.RawMessage) (json.RawMessage, error) {
				return json.RawMessage(`{"content":[{"type":"text","text":"found"}]}`), nil
			},
		}}}
	}
	thinking := `{"type":"thinking","thinking":"t","signature":"s"}`
	search := `{"type":"tool_use","id":"client2","name":"ToolSearch","input":{}}`
	response := `{"stop_reason":"tool_use","content":[` + strings.Join([]string{thinking, thinking,
		`{"type":"tool_use","id":"hidden","name":"connector","input":{}}`, clientCall, search, pendingCall}, ",") + `]}`
	turn, err := newLocal().Resolve(TrackWireTools(context.Background()), history(historyMessage("user", someText)), []byte(response), true)
	if err != nil || turn.Continue != nil {
		t.Fatalf("mixed turn was not handed to the client: %v", err)
	}
	replay := func(extra ...string) string {
		results := append([]string{clientResult, `{"type":"tool_result","tool_use_id":"client2","content":"ok"}`}, extra...)
		doc := ojson.NewDoc(history(historyMessage("user", someText), historyMessage("assistant", thinking, thinking, clientCall, search),
			historyMessage("user", results...), historyMessage("system", someText)))
		newLocal().restoreMixed(doc)
		return messageKinds(RepairServerBlocks(doc.Bytes()))
	}
	const ended = "text|thinking thinking tool_use tool_use tool_use|tool_result tool_result tool_result text|text"
	// A client retries, and the kept turn is replayed each time.
	for range 2 {
		if got := replay(someText); got != ended {
			t.Fatalf("history is %q, want %q", got, ended)
		}
	}
	// With nothing but results the turn is still open and the API runs the search.
	const open = "text|thinking thinking tool_use tool_use tool_use server_tool_use|tool_result tool_result tool_result|text"
	if got := replay(); got != open {
		t.Fatalf("history is %q, want %q", got, open)
	}
}

// Each expectation is what the Messages API accepts: it answers a pending call only in the reply that directly follows,
// and only while the user messages in between hold nothing but tool results.
func TestRepairPendingServerCalls(t *testing.T) {
	first := historyMessage("user", someText)
	calls := historyMessage("assistant", clientCall, pendingCall)
	results := historyMessage("user", clientResult)
	resultsAndText := historyMessage("user", clientResult, someText)
	const unchanged = ""
	for name, test := range map[string]struct {
		messages []string
		want     string
	}{
		"open turn":                       {[]string{first, calls, results}, unchanged},
		"open turn with a system message": {[]string{first, calls, results, historyMessage("system", someText)}, unchanged},
		"paused turn":                     {[]string{first, historyMessage("assistant", pendingCall)}, unchanged},
		"answered in the next reply":      {[]string{first, calls, results, historyMessage("assistant", pendingResult, someText), first}, unchanged},
		"answered in place":               {[]string{first, historyMessage("assistant", pendingCall, pendingResult, clientCall), resultsAndText}, unchanged},
		"text after the results":          {[]string{first, calls, resultsAndText}, "text|tool_use|tool_result text"},
		"text in a separate message":      {[]string{first, calls, results, first}, "text|tool_use|tool_result|text"},
		"string content":                  {[]string{first, calls, results, `{"role":"user","content":"hi"}`}, "text|tool_use|tool_result|"},
		"reply without the result":        {[]string{first, calls, results, historyMessage("assistant", someText), first}, "text|tool_use|tool_result|text|text"},
		"later tool round without the result": {[]string{first, calls, results, historyMessage("assistant", `{"type":"tool_use","id":"next"}`),
			historyMessage("user", `{"type":"tool_result","tool_use_id":"next"}`)}, "text|tool_use|tool_result|tool_use|tool_result"},
		"answered after the turn ended": {[]string{first, calls, resultsAndText, historyMessage("assistant", pendingResult, someText)},
			"text|tool_use|tool_result text|server_tool_use tool_search_tool_result text"},
		"nothing else in the message": {[]string{first, historyMessage("assistant", pendingCall), first}, "text|text|text"},
		"only thinking left": {[]string{first, historyMessage("assistant", `{"type":"thinking"}`, pendingCall), first},
			"text|thinking text|text"},
		"code that called a client tool": {[]string{first, historyMessage("assistant", `{"type":"server_tool_use","id":"srvtoolu_code","name":"code_execution"}`,
			`{"type":"tool_use","id":"client","caller":{"type":"code_execution_20260120","tool_id":"srvtoolu_code"}}`), resultsAndText}, unchanged},
	} {
		t.Run(name, func(t *testing.T) {
			payload := history(test.messages...)
			repaired := RepairServerBlocks(payload)
			if test.want == unchanged {
				if string(repaired) != string(payload) {
					t.Fatalf("changed a valid history: %s", repaired)
				}
				return
			}
			if got := messageKinds(repaired); got != test.want {
				t.Fatalf("history is %q, want %q", got, test.want)
			}
			if again := RepairServerBlocks(repaired); string(again) != string(repaired) {
				t.Fatalf("repairing twice changed the history: %s", again)
			}
		})
	}
}

// A call moved next to its result keeps the input the model gave it.
func TestRepairMovesTheOriginalServerCall(t *testing.T) {
	payload := history(historyMessage("user", someText), historyMessage("assistant", clientCall, pendingCall),
		historyMessage("user", clientResult, someText), historyMessage("assistant", pendingResult))
	if got := ojson.GetBytes(RepairServerBlocks(payload), "messages.3.content.0.input.query").String(); got != "mail" {
		t.Fatalf("moved call searches for %q", got)
	}
}
