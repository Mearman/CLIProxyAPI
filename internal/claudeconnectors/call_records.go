package claudeconnectors

import (
	"crypto/sha256"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/mcpgateway"
	log "github.com/sirupsen/logrus"
)

// A connector tool runs inside the proxy, so a client that is sent only the end of the turn holds no trace of it. For a
// call that can change something, that hides an action from the user and lets the model repeat it. Each such call is
// therefore put into the response as an mcp_tool_use and mcp_tool_result pair, the API's own form for a tool the server
// ran, which clients store and send back without running it. The API accepts the pair back only from a request that uses
// its MCP connector, so ExpandCallRecords turns it into an ordinary tool round first.

// recordServerName marks the pairs this proxy wrote, as opposed to those of the API's MCP connector.
const recordServerName = "cliproxy"

const (
	toolIDPrefix   = "toolu_"
	recordIDPrefix = "mcptoolu_"
)

// changesNothing reports whether the tool declares itself read-only. A tool that declares nothing may write.
func changesNothing(tool mcpgateway.Tool) bool {
	return ojson.GetBytes(tool.Annotations, "readOnlyHint").Type == ojson.True
}

// record adds the pair for a finished call to the content the client is sent.
func (l *LocalTools) record(call ojson.Result, result json.RawMessage) {
	id := recordIDPrefix + strings.TrimPrefix(call.Get("id").String(), toolIDPrefix)
	input := json.RawMessage(call.Get("input").Raw)
	if len(input) == 0 {
		input = json.RawMessage(`{}`)
	}
	reply := ojson.ParseBytes(result)
	pair := []json.RawMessage{
		marshal(map[string]any{"type": "mcp_tool_use", "id": id, "name": call.Get("name").String(), "server_name": recordServerName, "input": input}),
		marshal(map[string]any{"type": "mcp_tool_result", "tool_use_id": id, "is_error": reply.Get("is_error").Bool(), "content": recordText(reply.Get("content"))}),
	}
	l.records = append(l.records, pair...)
	l.carried = append(l.carried, pair...)
}

// recordText keeps the text of a tool result, the only content an mcp_tool_result holds.
func recordText(content ojson.Result) []map[string]any {
	if content.Type == ojson.String {
		return []map[string]any{{"type": "text", "text": content.String()}}
	}
	text := []map[string]any{}
	for _, block := range content.Array() {
		if block.Get("type").String() == "text" {
			text = append(text, map[string]any{"type": "text", "text": block.Get("text").String()})
			continue
		}
		text = append(text, map[string]any{"type": "text", "text": "(" + block.Get("type").String() + " content is not recorded)"})
	}
	return text
}

// recordRound splits the proxy's pairs off an assistant message's content and returns them as the assistant and user
// messages of a tool round, which is nil when there are none. Half a pair is dropped.
func recordRound(content []json.RawMessage) (round, rest []json.RawMessage) {
	results := make(map[string]ojson.Result)
	ours := make(map[string]bool)
	for _, raw := range content {
		block := ojson.ParseBytes(raw)
		switch block.Get("type").String() {
		case "mcp_tool_use":
			ours[block.Get("id").String()] = block.Get("server_name").String() == recordServerName
		case "mcp_tool_result":
			results[block.Get("tool_use_id").String()] = block
		}
	}
	var calls, replies []json.RawMessage
	// The cache markers of calls without a result, which are dropped, each with the position its block had.
	type droppedMarker struct {
		at     int
		marker string
	}
	var dropped []droppedMarker
	drop := func(block ojson.Result) {
		if marker := block.Get(cacheMarker).Raw; marker != "" {
			dropped = append(dropped, droppedMarker{len(rest), marker})
		}
	}
	for _, raw := range content {
		block := ojson.ParseBytes(raw)
		switch block.Get("type").String() {
		case "mcp_tool_use":
			id := block.Get("id").String()
			if !ours[id] {
				break
			}
			if result, answered := results[id]; answered {
				callID := toolIDPrefix + strings.TrimPrefix(id, recordIDPrefix)
				call := marshal(map[string]any{"type": "tool_use", "id": callID, "name": block.Get("name").String(), "input": json.RawMessage(block.Get("input").Raw)})
				if marker := block.Get(cacheMarker).Raw; marker != "" {
					call = withMarker(call, marker)
				}
				reply := marshal(map[string]any{"type": "tool_result", "tool_use_id": callID, "is_error": result.Get("is_error").Bool(), "content": json.RawMessage(result.Get("content").Raw)})
				if marker := result.Get(cacheMarker).Raw; marker != "" {
					reply = withMarker(reply, marker)
				}
				calls = append(calls, call)
				replies = append(replies, reply)
			} else {
				drop(block)
			}
			continue
		case "mcp_tool_result":
			if ours[block.Get("tool_use_id").String()] {
				continue
			}
		}
		rest = append(rest, raw)
	}
	for _, half := range dropped {
		if len(rest) != 0 {
			placeMarker(rest, half.at, half.marker)
		} else {
			placeMarker(replies, len(replies), half.marker)
		}
	}
	if len(calls) == 0 {
		return nil, rest
	}
	return []json.RawMessage{rawMessage("assistant", calls), rawMessage("user", replies)}, rest
}

// ExpandCallRecords puts each recorded call back into the history as a tool round before the message that holds it, so
// the model sees what it already did. It applies to every request, whatever tools the client is granted now.
func ExpandCallRecords(payload []byte) []byte {
	doc := ojson.NewDoc(payload)
	messages := doc.Get("messages")
	if !messages.IsArray() {
		return payload
	}
	var out []json.RawMessage
	changed := false
	for _, message := range messages.Array() {
		content := message.Get("content")
		if message.Get("role").String() != "assistant" || !content.IsArray() {
			out = append(out, json.RawMessage(message.Raw))
			continue
		}
		blocks := rawBlocks(content)
		round, rest := recordRound(blocks)
		if len(rest) == len(blocks) {
			out = append(out, json.RawMessage(message.Raw))
			continue
		}
		changed = true
		out = append(out, round...)
		if len(rest) != 0 {
			kept := ojson.NewDoc([]byte(message.Raw))
			if err := kept.SetRawBytes("content", rawList(rest)); err != nil {
				log.Warnf("failed to expand the recorded connector calls: %v", err)
				return payload
			}
			out = append(out, kept.Bytes())
		}
	}
	if !changed {
		return payload
	}
	if err := doc.SetRawBytes("messages", rawList(out)); err != nil {
		log.Warnf("failed to expand the recorded connector calls: %v", err)
		return payload
	}
	return doc.Bytes()
}

func rawBlocks(content ojson.Result) []json.RawMessage {
	var blocks []json.RawMessage
	for _, block := range content.Array() {
		blocks = append(blocks, json.RawMessage(block.Raw))
	}
	return blocks
}

// undelivered is what ran for a request whose response never reached the client.
type undelivered struct {
	records []json.RawMessage
	expires time.Time
}

// undeliveredKey names the conversation a request belongs to. A client also sends side requests under the same session
// that carry no tools of their own (a title, a summary), and those must not take the conversation's records.
func (l *LocalTools) undeliveredKey() ([32]byte, bool) {
	if l.caller.Session == "" || !l.clientTools {
		return [32]byte{}, false
	}
	return sha256.Sum256([]byte(strings.Join([]string{l.principal, l.caller.Session, l.caller.Agent}, "\x00"))), true
}

// KeepUndelivered holds the records of a request that failed or was cancelled after a call ran, for the conversation's
// next request. Without it a retry would run the call again.
func (l *LocalTools) KeepUndelivered() {
	if l == nil || len(l.records) == 0 {
		return
	}
	key, ok := l.undeliveredKey()
	if !ok {
		log.Warnf("claude connectors: %d connector calls ran for a request that was not answered, and no conversation to record them in is known", len(l.records)/2)
		return
	}
	now := time.Now()
	g := l.gateway
	g.mu.Lock()
	defer g.mu.Unlock()
	for other, held := range g.undelivered {
		if now.After(held.expires) {
			delete(g.undelivered, other)
		}
	}
	if g.undelivered == nil {
		g.undelivered = make(map[[32]byte]undelivered)
	}
	g.undelivered[key] = undelivered{records: markUndelivered(l.records), expires: now.Add(mixedTurnTTL)}
}

// undeliveredNote tells the model that a call it finds after the user's latest message ran before it.
const undeliveredNote = "(This call ran during an earlier request whose reply did not reach the user. It is done: do not repeat it.)"

func markUndelivered(records []json.RawMessage) []json.RawMessage {
	marked := slices.Clone(records)
	for i, raw := range marked {
		block := ojson.ParseBytes(raw)
		if block.Get("type").String() != "mcp_tool_result" || strings.Contains(block.Get("content").Raw, undeliveredNote) {
			continue
		}
		doc := ojson.NewDoc(raw)
		if err := doc.Set("content.-1", map[string]any{"type": "text", "text": undeliveredNote}); err != nil {
			log.Warnf("failed to mark an undelivered connector call: %v", err)
			continue
		}
		marked[i] = doc.Bytes()
	}
	return marked
}

// ResumeUndelivered continues the request from the calls an earlier one ran without delivering them: the model sees them
// as the round that follows the client's last message, and this response carries their records.
func (l *LocalTools) ResumeUndelivered(payload []byte) []byte {
	if l == nil {
		return payload
	}
	key, ok := l.undeliveredKey()
	if !ok {
		return payload
	}
	g := l.gateway
	g.mu.Lock()
	held, found := g.undelivered[key]
	delete(g.undelivered, key)
	g.mu.Unlock()
	if !found || time.Now().After(held.expires) {
		return payload
	}
	doc := ojson.NewDoc(payload)
	round, _ := recordRound(held.records)
	for _, message := range round {
		if err := doc.SetRawBytes("messages.-1", message); err != nil {
			log.Warnf("failed to resume the undelivered connector calls: %v", err)
			return payload
		}
	}
	log.Infof("claude connectors: resumed a conversation after %s connector calls whose response was not delivered", strconv.Itoa(len(held.records)/2))
	l.records = append(l.records, held.records...)
	l.carried = append(l.carried, held.records...)
	l.rounds = append(l.rounds, round...)
	return doc.Bytes()
}
