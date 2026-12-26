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
	writeCall = `{"type":"tool_use","id":"toolu_w","name":"send","input":{"to":"C1"}}`
	readCall  = `{"type":"tool_use","id":"toolu_r","name":"list","input":{}}`
)

func recordingTools(gateway *Gateway, runs *int) *LocalTools {
	tool := func(name, annotations string) mcpgateway.BoundTool {
		return mcpgateway.BoundTool{
			Tool:       mcpgateway.Tool{Name: name, Annotations: json.RawMessage(annotations)},
			Authorized: func() bool { return true },
			Call: func(context.Context, map[string]json.RawMessage) (json.RawMessage, error) {
				*runs++
				return json.RawMessage(`{"content":[{"type":"text","text":"done"}]}`), nil
			},
		}
	}
	local := &LocalTools{gateway: gateway, principal: "p", clientTools: true, targets: map[string]mcpgateway.BoundTool{
		"send": tool("send", `{"readOnlyHint":false}`), "list": tool("list", `{"readOnlyHint":true}`), "undeclared": tool("undeclared", ``),
	}}
	local.SetCaller(Caller{Session: "s", Agent: "main"})
	return local
}

func connectorContext() context.Context {
	ctx := TrackWireTools(context.Background())
	tracker := ctx.Value(wireToolsKey{}).(*WireTools)
	tracker.names.Store(map[string]bool{"send": true, "list": true, "undeclared": true})
	return ctx
}

func toolReply(blocks ...string) []byte {
	return []byte(`{"stop_reason":"tool_use","content":[` + strings.Join(blocks, ",") + `]}`)
}

func carriedJSON(local *LocalTools) string { return string(marshal(local.Carried())) }

// What a call changed must be in the content the client stores, whichever way the turn goes on.
func TestWritesAreRecordedForTheClient(t *testing.T) {
	for name, test := range map[string]struct {
		blocks []string
		want   string
	}{
		"write, round continued":             {[]string{writeCall}, "mcp_tool_use mcp_tool_result"},
		"write beside a client tool":         {[]string{writeCall, clientCall}, "mcp_tool_use mcp_tool_result"},
		"read":                               {[]string{readCall}, ""},
		"read and write":                     {[]string{readCall, writeCall}, "mcp_tool_use mcp_tool_result"},
		"tool that does not say it reads":    {[]string{`{"type":"tool_use","id":"toolu_u","name":"undeclared"}`}, "mcp_tool_use mcp_tool_result"},
		"write beside a pending tool search": {[]string{pendingCall, writeCall}, "server_tool_use mcp_tool_use mcp_tool_result"},
	} {
		t.Run(name, func(t *testing.T) {
			runs := 0
			local := recordingTools(&Gateway{mixed: map[[32]byte]mixedTurn{}}, &runs)
			if _, err := local.Resolve(connectorContext(), history(historyMessage("user", someText)), toolReply(test.blocks...), true); err != nil {
				t.Fatal(err)
			}
			if got := messageKinds([]byte(`{"messages":[{"content":` + carriedJSON(local) + `}]}`)); got != test.want {
				t.Fatalf("client is sent %q, want %q", got, test.want)
			}
		})
	}
}

// The history the client sends back must show the model the call and its result, also when the proxy that ran it has
// restarted and the turn ended in text.
func TestRecordedWriteReturnsAsAToolRound(t *testing.T) {
	runs := 0
	local := recordingTools(&Gateway{mixed: map[[32]byte]mixedTurn{}}, &runs)
	if _, err := local.Resolve(connectorContext(), history(historyMessage("user", someText)), toolReply(writeCall), true); err != nil {
		t.Fatal(err)
	}
	var blocks []string
	for _, raw := range local.Carried() {
		blocks = append(blocks, string(raw))
	}
	sent := history(historyMessage("user", someText), historyMessage("assistant", append(blocks, someText)...), historyMessage("user", someText))
	expanded := ExpandCallRecords(sent)
	if got := messageKinds(expanded); got != "text|tool_use|tool_result|text|text" {
		t.Fatalf("history is %q", got)
	}
	call, result := ojson.GetBytes(expanded, "messages.1.content.0"), ojson.GetBytes(expanded, "messages.2.content.0")
	if call.Get("id").String() != "toolu_w" || call.Get("name").String() != "send" || call.Get("input.to").String() != "C1" {
		t.Fatalf("restored call is %s", call.Raw)
	}
	if result.Get("tool_use_id").String() != "toolu_w" || result.Get("content.0.text").String() != "done" {
		t.Fatalf("restored result is %s", result.Raw)
	}
	if string(ExpandCallRecords(expanded)) != string(expanded) {
		t.Fatal("expanding twice changed the history")
	}
}

func TestExpandLeavesOtherServersCallsAlone(t *testing.T) {
	payload := history(historyMessage("assistant", `{"type":"mcp_tool_use","id":"mcptoolu_x","name":"n","server_name":"theirs","input":{}}`, `{"type":"mcp_tool_result","tool_use_id":"mcptoolu_x","content":[]}`))
	if got := ExpandCallRecords(payload); string(got) != string(payload) {
		t.Fatalf("changed another server's call: %s", got)
	}
}

// A request that fails after a write must not make the client's retry write again.
func TestUndeliveredWriteIsResumed(t *testing.T) {
	gateway := &Gateway{mixed: map[[32]byte]mixedTurn{}}
	runs := 0
	failed := recordingTools(gateway, &runs)
	request := history(historyMessage("user", someText))
	if _, err := failed.Resolve(connectorContext(), request, toolReply(writeCall), true); err != nil {
		t.Fatal(err)
	}
	failed.KeepUndelivered()

	side := recordingTools(gateway, &runs)
	side.clientTools = false
	if got := side.ResumeUndelivered(request); string(got) != string(request) {
		t.Fatal("a request without the client's tools took the conversation's records")
	}
	retry := recordingTools(gateway, &runs)
	if got := messageKinds(retry.ResumeUndelivered(request)); got != "text|tool_use|tool_result" {
		t.Fatalf("retry sends %q", got)
	}
	if carried := carriedJSON(retry); !strings.Contains(carried, "mcptoolu_w") || strings.Count(carried, undeliveredNote) != 1 {
		t.Fatalf("retry carries %s", carried)
	}
	// A retry that fails too hands the same records on, marked once.
	retry.KeepUndelivered()
	retry = recordingTools(gateway, &runs)
	retry.ResumeUndelivered(request)
	if carried := carriedJSON(retry); strings.Count(carried, undeliveredNote) != 1 {
		t.Fatalf("second retry carries %s", carried)
	}
	if got := recordingTools(gateway, &runs).ResumeUndelivered(request); string(got) != string(request) {
		t.Fatal("the records were resumed twice")
	}
	if runs != 1 {
		t.Fatalf("the write ran %d times", runs)
	}
}
