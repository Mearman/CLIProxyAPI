package account

import (
	"fmt"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
)

type codexTranscriptTurn struct {
	Role      string          `json:"role"`
	Parent    string          `json:"parent,omitempty"`
	CreatedAt json.RawMessage `json:"created_at,omitempty"`
	Messages  [][]string      `json:"messages"`
}

func projectCodexCloudTranscript(taskID string, doc ojson.Result) (json.RawMessage, error) {
	mapping := doc.Get("turn_mapping")
	if !mapping.IsObject() {
		return nil, fmt.Errorf("Codex Cloud response did not contain a task transcript")
	}
	turns := make(map[string]codexTranscriptTurn)
	for id, node := range mapping.Map() {
		turn := node.Get("turn")
		role := turn.Get("role").String()
		var items ojson.Result
		switch role {
		case "user":
			items = turn.Get("input_items")
		case "assistant":
			items = turn.Get("output_items")
		default:
			continue
		}
		if id == "" || node.Get("id").String() != id || turn.Get("id").String() != id {
			return nil, fmt.Errorf("Codex Cloud transcript contained an inconsistent turn ID")
		}
		entry := codexTranscriptTurn{
			Role:     role,
			Messages: codexTranscriptMessages(items, role),
		}
		if parent := node.Get("parent"); parent.Type == ojson.String {
			entry.Parent = parent.String()
		}
		if createdAt := turn.Get("created_at"); createdAt.Type == ojson.String || createdAt.Type == ojson.Number {
			entry.CreatedAt = json.RawMessage(createdAt.Raw)
		}
		turns[id] = entry
	}
	result := map[string]any{"task_id": taskID, "turns": turns}
	if current := doc.Get("current_turn_id"); current.Type == ojson.String {
		result["current_turn_id"] = current.String()
	}
	return json.Marshal(result)
}

func codexTranscriptMessages(items ojson.Result, role string) [][]string {
	messages := make([][]string, 0)
	for _, item := range items.Array() {
		if item.Get("type").String() != "message" || item.Get("role").String() != role {
			continue
		}
		var parts []string
		for _, part := range item.Get("content").Array() {
			text := part.Get("text")
			if part.Get("content_type").String() == "text" && text.Type == ojson.String {
				parts = append(parts, text.String())
			}
		}
		if len(parts) > 0 {
			messages = append(messages, parts)
		}
	}
	return messages
}
