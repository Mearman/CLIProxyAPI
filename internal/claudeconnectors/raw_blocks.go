package claudeconnectors

import (
	"bytes"
	"slices"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
)

// Prompt caching matches identical prefixes
// (https://platform.claude.com/docs/en/build-with-claude/prompt-caching#what-invalidates-the-cache), so a history that
// is edited keeps every block it did not change exactly as it was written. Marshalling a json.RawMessage compacts and
// escapes it, so lists of raw blocks are joined instead.

// rawList writes the values as a JSON array without re-encoding them.
func rawList(values []json.RawMessage) json.RawMessage {
	out := []byte{'['}
	for i, value := range values {
		if i > 0 {
			out = append(out, ',')
		}
		out = append(out, value...)
	}
	return append(out, ']')
}

// rawMessage writes a message holding the blocks as they are.
func rawMessage(role string, blocks []json.RawMessage) json.RawMessage {
	out := append([]byte(`{"content":`), rawList(blocks)...)
	return append(out, `,"role":"`+role+`"}`...)
}

const cacheMarker = "cache_control"

func markerOf(block []byte) string { return ojson.GetBytes(block, cacheMarker).Raw }

// withMarker adds the marker to a block that has none, leaving the rest of the block as it was.
func withMarker(block json.RawMessage, marker string) json.RawMessage {
	trimmed := bytes.TrimRight(block, " \t\r\n")
	out := slices.Clone(trimmed[:len(trimmed)-1])
	out = append(out, `,"`+cacheMarker+`":`+marker...)
	return append(out, '}')
}

// placeMarker moves the marker of a block that is being removed to the last block before index that can hold one, or the
// first after it. Thinking blocks cannot be marked.
func placeMarker(blocks []json.RawMessage, index int, marker string) {
	candidates := make([]int, 0, len(blocks))
	for i := index - 1; i >= 0; i-- {
		candidates = append(candidates, i)
	}
	for i := index; i < len(blocks); i++ {
		candidates = append(candidates, i)
	}
	for _, i := range candidates {
		kind := ojson.GetBytes(blocks[i], "type").String()
		if kind == "thinking" || kind == "redacted_thinking" || markerOf(blocks[i]) != "" {
			continue
		}
		blocks[i] = withMarker(blocks[i], marker)
		return
	}
}
