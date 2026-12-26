package claudeconnectors

import (
	"slices"
	"strconv"
	"strings"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	log "github.com/sirupsen/logrus"
)

// The API runs server tools itself. When the model calls one alongside a client tool, the response ends with the
// server_tool_use unanswered and the next response opens with its result, and the API refuses a history holding that
// result without the call. A connector round the proxy continues by itself is never sent to the client, so its server
// blocks have to be carried into the response the client does get. The opposite half is refused too: a call the client's
// next message leaves no way to answer (see RepairServerBlocks).

func isServerResult(kind string) bool {
	return kind != "tool_result" && strings.HasSuffix(kind, "_tool_result")
}

func isServerCall(kind string) bool {
	return kind == "server_tool_use" || kind == "mcp_tool_use"
}

func serverBlocks(content []json.RawMessage) []json.RawMessage {
	var kept []json.RawMessage
	for _, raw := range content {
		if kind := ojson.GetBytes(raw, "type").String(); isServerCall(kind) || isServerResult(kind) {
			kept = append(kept, raw)
		}
	}
	return kept
}

// Carried returns the server tool blocks of the rounds the client was not sent, and the records of the calls that may
// have changed something. They precede the content of the response the client is sent.
func (l *LocalTools) Carried() []json.RawMessage {
	return slices.Clone(l.carried)
}

// serverCallName names the server tool that produces results of the given type, or "" when the call cannot be
// reconstructed from its result.
func serverCallName(kind, searchTool string) string {
	switch kind {
	case "tool_search_tool_result":
		if searchTool == "" {
			return ToolSearchName
		}
		return searchTool
	case "web_search_tool_result", "web_fetch_tool_result", "code_execution_tool_result",
		"bash_code_execution_tool_result", "text_editor_code_execution_tool_result", "advisor_tool_result":
		return strings.TrimSuffix(kind, "_tool_result")
	}
	return ""
}

// missingServerBlock stands in for a removed block where the message would otherwise be empty or end in thinking.
const missingServerBlock = "(A server tool call did not complete.)"

// serverCallPlacement says which server tool calls of a history the API accepts where they are.
type serverCallPlacement struct {
	// answers holds the first message with a result for each call ID.
	answers map[string]int
	// replies holds, for each assistant message, the assistant message that continues its turn. It is -1 when the turn
	// ended first and the number of messages when the turn is still open.
	replies map[int]int
	// running holds the code execution calls whose code called a client tool.
	running map[string]bool
	total   int
}

func placeServerCalls(messages []ojson.Result) serverCallPlacement {
	placement := serverCallPlacement{answers: make(map[string]int), replies: make(map[int]int), running: make(map[string]bool), total: len(messages)}
	reply := len(messages)
	for i := len(messages) - 1; i >= 0; i-- {
		content := messages[i].Get("content")
		switch messages[i].Get("role").String() {
		case "user":
			if !onlyToolResults(content) {
				reply = -1
			}
		case "assistant":
			placement.replies[i] = reply
			reply = i
			if !content.IsArray() {
				continue
			}
			for _, block := range content.Array() {
				if isServerResult(block.Get("type").String()) {
					placement.answers[block.Get("tool_use_id").String()] = i
				}
				if caller := block.Get("caller.tool_id").String(); caller != "" {
					placement.running[caller] = true
				}
			}
		}
	}
	return placement
}

// onlyToolResults reports whether a user message continues the assistant's turn. Anything beside the results, even
// after them, ends it.
func onlyToolResults(content ojson.Result) bool {
	if !content.IsArray() {
		return false
	}
	for _, block := range content.Array() {
		if block.Get("type").String() != "tool_result" {
			return false
		}
	}
	return true
}

// accepts reports whether the call may stay in message i. The API runs a call left pending beside a client tool when the
// client tool's results arrive, and opens its next reply with the result
// (https://platform.claude.com/docs/en/agents-and-tools/tool-use/server-tools#mixing-server-tools-and-client-tools-in-one-turn).
// It refuses the call once the turn has ended or a reply without the result follows. A code execution call that called a
// client tool is already running and is answered after any number of rounds, and removing it would orphan the client
// tool's caller, so it always stays.
func (p serverCallPlacement) accepts(id string, i int) bool {
	if p.running[id] {
		return true
	}
	if answer, answered := p.answers[id]; answered {
		return answer == i || answer == p.replies[i]
	}
	return p.replies[i] == p.total
}

// RepairServerBlocks makes the server tool calls and results of a history pair up as the API requires, so a conversation
// that lost one half, or whose client added text while a call was pending, can continue. A call the API can no longer
// answer is removed, or moved in front of its result when a later turn holds one. A result without a call gets one back,
// or is removed when the call cannot be reconstructed. A provider-managed thread holds earlier messages the request does
// not, so it is left alone.
func RepairServerBlocks(payload []byte) []byte {
	doc := ojson.NewDoc(payload)
	history := doc.Get("messages")
	if !history.IsArray() || doc.Get("thread").Exists() {
		return payload
	}
	messages := history.Array()
	placement := placeServerCalls(messages)
	searchTool := searchToolName(doc)
	called := make(map[string]bool)
	removed := make(map[string]json.RawMessage)
	changed := false
	for i, message := range messages {
		content := message.Get("content")
		if message.Get("role").String() != "assistant" || !content.IsArray() {
			continue
		}
		var repaired []json.RawMessage
		// The cache markers of removed blocks, each with the position its block had.
		type removedMarker struct {
			at     int
			marker string
		}
		var markers []removedMarker
		touched := false
		drop := func(raw string) {
			if marker := markerOf([]byte(raw)); marker != "" {
				markers = append(markers, removedMarker{len(repaired), marker})
			}
		}
		for _, block := range content.Array() {
			kind := block.Get("type").String()
			if isServerCall(kind) {
				id := block.Get("id").String()
				if !placement.accepts(id, i) {
					log.Warnf("removed the unanswered %s %s: its turn ended before the API ran it", kind, id)
					removed[id] = json.RawMessage(block.Raw)
					touched = true
					// A call moved in front of a later result takes its marker with it.
					if answer, answered := placement.answers[id]; !answered || answer < i {
						drop(block.Raw)
					}
					continue
				}
				called[id] = true
			}
			if id := block.Get("tool_use_id").String(); isServerResult(kind) && !called[id] {
				touched = true
				call, found := removed[id]
				if !found {
					name := serverCallName(kind, searchTool)
					if name == "" {
						log.Warnf("removed orphan %s %s: its server tool call cannot be reconstructed", kind, id)
						drop(block.Raw)
						continue
					}
					call = marshal(map[string]any{"type": "server_tool_use", "id": id, "name": name, "input": serverCallInput(kind)})
				}
				log.Warnf("restored the missing server tool call %s for an orphan %s", id, kind)
				called[id] = true
				repaired = append(repaired, call)
			}
			repaired = append(repaired, json.RawMessage(block.Raw))
		}
		if !touched {
			continue
		}
		if endsInThinking(repaired) {
			repaired = append(repaired, marshal(map[string]any{"type": "text", "text": missingServerBlock}))
		}
		for _, removedBlock := range markers {
			placeMarker(repaired, removedBlock.at, removedBlock.marker)
		}
		if err := doc.SetRawBytes("messages."+strconv.Itoa(i)+".content", rawList(repaired)); err != nil {
			log.Warnf("failed to repair the server tool blocks: %v", err)
			return payload
		}
		changed = true
	}
	if !changed {
		return payload
	}
	return doc.Bytes()
}

// endsInThinking reports whether the blocks are empty or end in a thinking block, neither of which can close a message.
func endsInThinking(blocks []json.RawMessage) bool {
	if len(blocks) == 0 {
		return true
	}
	kind := ojson.GetBytes(blocks[len(blocks)-1], "type").String()
	return kind == "thinking" || kind == "redacted_thinking"
}

// serverCallInput is the smallest input each server tool's call accepts; the lost call's own input is unknown.
func serverCallInput(kind string) map[string]any {
	switch kind {
	case "tool_search_tool_result", "web_search_tool_result":
		return map[string]any{"query": "unknown"}
	case "web_fetch_tool_result":
		return map[string]any{"url": "https://example.com/"}
	case "code_execution_tool_result":
		return map[string]any{"code": ""}
	case "bash_code_execution_tool_result":
		return map[string]any{"command": ""}
	case "text_editor_code_execution_tool_result":
		return map[string]any{"command": "view", "path": "unknown"}
	}
	return map[string]any{}
}
