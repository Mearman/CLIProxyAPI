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
// blocks have to be carried into the response the client does get.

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

// Carried returns the server tool blocks of the rounds the client was not sent. They precede the content of the
// response the client is sent.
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

// RepairOrphanServerResults restores the call of every server tool result in the history that no earlier block makes,
// so a conversation that already lost one can continue. A result whose call cannot be reconstructed is removed. A
// provider-managed thread holds earlier messages the request does not, so it is left alone.
func RepairOrphanServerResults(payload []byte) []byte {
	doc := ojson.NewDoc(payload)
	messages := doc.Get("messages")
	if !messages.IsArray() || doc.Get("thread").Exists() {
		return payload
	}
	searchTool := searchToolName(doc)
	called := make(map[string]bool)
	changed := false
	for i, message := range messages.Array() {
		content := message.Get("content")
		if !content.IsArray() {
			continue
		}
		var repaired []json.RawMessage
		touched := false
		for _, block := range content.Array() {
			kind := block.Get("type").String()
			if isServerCall(kind) {
				called[block.Get("id").String()] = true
			}
			id := block.Get("tool_use_id").String()
			if message.Get("role").String() == "assistant" && isServerResult(kind) && !called[id] {
				touched = true
				name := serverCallName(kind, searchTool)
				if name == "" {
					log.Warnf("removed orphan %s %s: its server tool call cannot be reconstructed", kind, id)
					continue
				}
				log.Warnf("restored the missing server_tool_use %s for an orphan %s", id, kind)
				called[id] = true
				repaired = append(repaired, marshal(map[string]any{"type": "server_tool_use", "id": id, "name": name, "input": serverCallInput(kind)}))
			}
			repaired = append(repaired, json.RawMessage(block.Raw))
		}
		if !touched {
			continue
		}
		if len(repaired) == 0 {
			repaired = append(repaired, marshal(map[string]any{"type": "text", "text": "(A tool result was lost.)"}))
		}
		if err := doc.Set("messages."+strconv.Itoa(i)+".content", repaired); err != nil {
			log.Warnf("failed to repair orphan server tool results: %v", err)
			return payload
		}
		changed = true
	}
	if !changed {
		return payload
	}
	return doc.Bytes()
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
