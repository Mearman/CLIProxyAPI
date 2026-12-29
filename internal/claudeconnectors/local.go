package claudeconnectors

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/mcpgateway"
	log "github.com/sirupsen/logrus"
)

type LocalTools struct {
	// ledger records each call under caller, the client session; nil records nothing.
	ledger *CallLedger
	caller Caller
	// gate is the command asked before each call that may change something (see call_gate.go).
	gate      []string
	gateway   *Gateway
	principal string
	targets   map[string]mcpgateway.BoundTool
	// available holds every tool the principal may call now, by name, for the turns read back from disk.
	available map[string]mcpgateway.BoundTool
	// remote names the remote MCP tools, whose embedded resources are turned into blocks the Messages API reads.
	remote map[string]bool
	// carried holds what the client is sent of the work it does not otherwise see: the server tool blocks of the rounds
	// continued without it, and records.
	carried []json.RawMessage
	// records holds the pairs for the calls that may have changed something (see call_records.go).
	records []json.RawMessage
	// clientTools says that the client declared tools of its own.
	clientTools bool
	// rounds holds the whole messages of those rounds, and ran the tools they called.
	rounds []json.RawMessage
	ran    []mcpgateway.BoundTool
}

type wireToolsKey struct{}

type WireTools struct {
	names atomic.Value
}

func TrackWireTools(ctx context.Context) context.Context {
	return context.WithValue(ctx, wireToolsKey{}, &WireTools{})
}

// ObserveWireTools records the final tool list after user payload rules.
func ObserveWireTools(ctx context.Context, doc *ojson.Doc, native bool, originalNames map[string]string) {
	tracker, ok := ctx.Value(wireToolsKey{}).(*WireTools)
	if !ok {
		return
	}
	names := make(map[string]bool)
	if native {
		for _, entry := range doc.Get("tools").Array() {
			name := entry.Get("name").String()
			if original := originalNames[name]; original != "" {
				name = original
			}
			names[name] = true
		}
	}
	tracker.names.Store(names)
}

// mixedTurn is what the client did not see of a response that asked it to run tools: the earlier rounds as whole messages,
// the final round as the model wrote it, and the results of the connector calls in that final round.
type mixedTurn struct {
	// targets holds the tools the turn called. A turn read back from disk has names instead.
	targets   []mcpgateway.BoundTool
	names     []string
	prior     []json.RawMessage
	assistant []json.RawMessage
	results   []json.RawMessage
	size      int
	expires   time.Time
}

type LocalTurn struct {
	Continue []byte
	Response []byte
	Hidden   map[string]bool
}

// The kept turns share one byte budget, so that busy sessions do not push each other out after a handful of turns. A turn
// stays for mixedTurnTTL after the last request that replayed it.
const mixedTurnsMaxBytes = 64 << 20
const mixedTurnTTL = time.Hour

// PrepareLocal injects only the tools granted to this authenticated client.
func (g *Gateway) PrepareLocal(ctx context.Context, principal string, payload []byte) ([]byte, *LocalTools) {
	if g == nil || g.manager == nil || principal == "" {
		return payload, nil
	}
	doc := ojson.NewDoc(payload)
	// A provider-managed thread owns its message history and continuation IDs.
	if !doc.Get("messages").IsArray() || doc.Get("thread").Exists() {
		return payload, nil
	}
	existing := doc.Get("tools")
	if existing.Exists() && !existing.IsArray() {
		return payload, nil
	}
	if (existing.Exists() && len(existing.Array()) == 0) || doc.Get("tool_choice.type").String() == "none" {
		if bytes.Contains(payload, []byte(remoteToolPrefix)) {
			dropMissingReferences(doc)
			return doc.Bytes(), nil
		}
		return payload, nil
	}
	local := &LocalTools{ledger: g.Ledger, gateway: g, principal: principal, targets: make(map[string]mcpgateway.BoundTool), remote: make(map[string]bool), clientTools: len(existing.Array()) != 0}
	if cfg := g.config(); cfg != nil {
		local.gate = cfg.ConnectorCallGate
	}
	names := make(map[string]bool)
	for _, entry := range doc.Get("tools").Array() {
		names[entry.Get("name").String()] = true
	}
	tools := g.CodexAccounts.BindTools(principal)
	aliases := make(map[string]string)
	// A remote MCP tool serves several accounts, named by an argument.
	var shared map[string][]string
	if g.RemoteMCP != nil {
		remote, remoteAliases := g.RemoteMCP.BindTools(ctx, principal)
		tools = append(tools, remote...)
		for _, entry := range remote {
			local.remote[entry.Name] = true
		}
		shared = remoteAliases
	}
	for _, entry := range g.tools(ctx, principal) {
		aliases[entry.tool.Name] = entry.alias
		tools = append(tools, mcpgateway.BoundTool{
			Tool: entry.tool,
			Authorized: func() bool {
				_, token := g.authorizedTarget(principal, entry)
				return token != ""
			},
			Call: func(callCtx context.Context, args map[string]json.RawMessage) (json.RawMessage, error) {
				return g.invoke(callCtx, principal, entry, args)
			},
		})
	}
	local.available = toolsByName(tools)
	local.restoreMixed(doc)
	var candidates []mcpgateway.BoundTool
	for _, entry := range tools {
		if !names[entry.Name] {
			candidates = append(candidates, entry)
		}
	}
	kept, deferred := fitToBudget(candidates)
	for _, entry := range kept {
		if names[entry.Name] {
			continue
		}
		definition := map[string]any{"name": entry.Name, "description": entry.Description, "input_schema": entry.InputSchema}
		if deferred {
			definition["defer_loading"] = true
		}
		if err := doc.Set("tools.-1", definition); err == nil {
			local.targets[entry.Name] = entry
			names[entry.Name] = true
		}
	}
	if deferred && len(local.targets) > 0 {
		search := searchToolName(doc)
		if search == "" {
			// At least one tool must stay loaded, and the model finds the deferred ones through this tool, which the API runs itself.
			search = ToolSearchName
			_ = doc.Set("tools.-1", map[string]any{"type": ToolSearchType, "name": ToolSearchName})
		}
		var accounts []string
		for name := range local.targets {
			if alias := aliases[name]; alias != "" && !slices.Contains(accounts, alias) {
				accounts = append(accounts, alias)
			}
		}
		slices.Sort(accounts)
		var byArgument []string
		for name := range local.targets {
			for _, alias := range shared[name] {
				if !slices.Contains(byArgument, alias) {
					byArgument = append(byArgument, alias)
				}
			}
		}
		slices.Sort(byArgument)
		announceDeferredTools(doc, search, accounts, byArgument)
	}
	dropMissingReferences(doc)
	if len(local.targets) == 0 {
		return doc.Bytes(), nil
	}
	return doc.Bytes(), local
}

// remoteToolPrefix starts the name of every tool of the remote MCP gateway.
const remoteToolPrefix = "mcp__cliproxy__"

// dropMissingReferences removes references in the history to remote MCP tools the request does not define, which the API
// refuses. A tool goes missing when its server cannot be listed, or its grant or consent is withdrawn.
func dropMissingReferences(doc *ojson.Doc) {
	defined := make(map[string]bool)
	for _, entry := range doc.Get("tools").Array() {
		defined[entry.Get("name").String()] = true
	}
	prune := func(path string, list ojson.Result, emptied any) {
		kept := []json.RawMessage{}
		for _, item := range list.Array() {
			name := item.Get("tool_name").String()
			if item.Get("type").String() == "tool_reference" && strings.HasPrefix(name, remoteToolPrefix) && !defined[name] {
				continue
			}
			kept = append(kept, json.RawMessage(item.Raw))
		}
		if len(kept) == len(list.Array()) {
			return
		}
		if len(kept) == 0 && emptied != nil {
			_ = doc.Set(path, emptied)
			return
		}
		_ = doc.SetRawBytes(path, rawList(kept))
	}
	for i, message := range doc.Get("messages").Array() {
		for j, block := range message.Get("content").Array() {
			path := "messages." + strconv.Itoa(i) + ".content." + strconv.Itoa(j) + ".content"
			switch block.Get("type").String() {
			case "tool_search_tool_result":
				if list := block.Get("content.tool_references"); list.IsArray() {
					prune(path+".tool_references", list, nil)
				}
			case "tool_result":
				if list := block.Get("content"); list.IsArray() {
					prune(path, list, "The tool is no longer available.")
				}
			}
		}
	}
}

// searchToolName returns the name of the API's own tool search tool in the request, or "" when it has none.
func searchToolName(doc *ojson.Doc) string {
	for _, entry := range doc.Get("tools").Array() {
		if strings.HasPrefix(entry.Get("type").String(), "tool_search_tool_") {
			return entry.Get("name").String()
		}
	}
	return ""
}

// announceDeferredTools tells the model that deferred tools exist and which tool finds them. A client such as Claude
// Code has a ToolSearch of its own that lists only the tools the client knows, so without this the model never looks
// for the connector tools. The note is the last system block and carries no cache marker, so the cached prefix is
// unchanged; a request that already carries it is left as it is.
//
// accounts are the names of the granted accounts. Several accounts offer the same tools, and a search returns only a
// handful of them, so without the names the model takes the accounts it did not see to be missing.
func announceDeferredTools(doc *ojson.Doc, search string, accounts, byArgument []string) {
	// Without remote MCP tools the note is worded as it was, so those requests are unchanged.
	source := "connected claude.ai accounts"
	if len(byArgument) > 0 {
		source = "connected accounts"
	}
	note := fmt.Sprintf("Tools from the user's %s (mail, calendar, documents, chat, boards, research databases and Artifact tools) are deferred. They are not in ToolSearch, which lists only the client's own tools. To use one, call the %s tool with a few keywords, then call a tool it returns. The client's built-in Artifact tool signs in separately: when it is refused, now or earlier in this conversation, these deferred tools still work, so search for get_artifact or read_artifact and pass the last part of the artifact URL as the slug, trying another account if one refuses it.", source, search)
	if len(accounts) > 0 {
		note += fmt.Sprintf(" The connected accounts are named: %s. Each tool's description starts with the account it acts on, so to use one account's tools put its exact name in the search.", strings.Join(accounts, ", "))
	}
	if len(byArgument) > 0 {
		note += fmt.Sprintf(" Tools that take an account argument are listed once for these accounts: %s.", strings.Join(byArgument, ", "))
	}
	system := doc.Get("system")
	var blocks []any
	switch {
	case !system.Exists():
	case system.IsArray():
		for _, block := range system.Array() {
			if block.Get("text").String() == note {
				return
			}
		}
		_ = doc.Set("system.-1", map[string]any{"type": "text", "text": note})
		return
	default:
		blocks = append(blocks, map[string]any{"type": "text", "text": system.String()})
	}
	blocks = append(blocks, map[string]any{"type": "text", "text": note})
	_ = doc.Set("system", blocks)
}

// HasHiddenRounds reports whether a round was continued that the client has not seen.
func (l *LocalTools) HasHiddenRounds() bool { return len(l.rounds) != 0 }

func (l *LocalTools) Owns(name string) bool {
	_, ok := l.targets[name]
	return ok
}

// Resolve runs a completed tool turn and either builds a continuation or returns
// a response containing only the tools owned by the requesting client.
func (l *LocalTools) Resolve(ctx context.Context, payload, response []byte, allowContinuation bool) (LocalTurn, error) {
	reply := ojson.ParseBytes(response)
	turn := LocalTurn{Response: response, Hidden: make(map[string]bool)}
	var all, visible, results []json.RawMessage
	allIDs := make(map[string]bool)
	for _, block := range reply.Get("content").Array() {
		raw := json.RawMessage(block.Raw)
		all = append(all, raw)
		_, own := l.targets[block.Get("name").String()]
		if block.Get("type").String() != "tool_use" {
			visible = append(visible, raw)
			continue
		}
		id := block.Get("id").String()
		if id == "" || allIDs[id] {
			return LocalTurn{}, fmt.Errorf("invalid Claude connector tool call ID")
		}
		allIDs[id] = true
		if !own {
			visible = append(visible, raw)
			continue
		}
		turn.Hidden[id] = true
	}
	if len(turn.Hidden) == 0 {
		// The client keeps none of the rounds continued before this response, so they are kept for its next request.
		if len(l.rounds) != 0 {
			l.saveMixed(clientToolIDs(reply.Get("content")), all, nil, nil)
		}
		return turn, nil
	}
	if reply.Get("stop_reason").String() != "tool_use" {
		return LocalTurn{}, fmt.Errorf("incomplete Claude connector tool turn")
	}
	doc := ojson.NewDoc(payload)
	if !doc.Get("messages").IsArray() {
		return LocalTurn{}, fmt.Errorf("cannot continue Claude connector tool call without messages")
	}
	clientIDs := clientToolIDs(ojson.ParseBytes(marshal(visible)))
	if !allowContinuation && len(clientIDs) == 0 {
		return LocalTurn{}, fmt.Errorf("Claude connector tool round limit exceeded")
	}
	if len(clientIDs) == 0 {
		l.carried = append(l.carried, serverBlocks(all)...)
	}
	var executed []mcpgateway.BoundTool
	for _, raw := range all {
		block := ojson.ParseBytes(raw)
		id := block.Get("id").String()
		if block.Get("type").String() != "tool_use" || !turn.Hidden[id] {
			continue
		}
		entry := l.targets[block.Get("name").String()]
		executed = append(executed, entry)
		result := l.result(ctx, id, entry, block.Get("input"))
		results = append(results, result)
		if wireToolAllowed(ctx, entry.Name) && !mcpgateway.IsReadOnly(entry.Tool) {
			l.record(block, result)
		}
	}
	if len(clientIDs) != 0 {
		out := ojson.NewDoc(response)
		if err := out.Set("content", visible); err != nil {
			return LocalTurn{}, err
		}
		l.saveMixed(clientIDs, all, results, executed)
		turn.Response = out.Bytes()
		return turn, nil
	}
	round := []json.RawMessage{rawMessage("assistant", all), rawMessage("user", results)}
	for _, message := range round {
		if err := doc.SetRawBytes("messages.-1", message); err != nil {
			return LocalTurn{}, err
		}
	}
	l.rounds = append(l.rounds, round...)
	l.ran = append(l.ran, executed...)
	turn.Continue = doc.Bytes()
	turn.Response = nil
	return turn, nil
}

func (l *LocalTools) result(ctx context.Context, id string, entry mcpgateway.BoundTool, input ojson.Result) json.RawMessage {
	var args map[string]json.RawMessage
	var err error
	var raw json.RawMessage
	switch {
	case !wireToolAllowed(ctx, entry.Name):
		err = fmt.Errorf("Claude connector tool was excluded from the upstream request")
	case input.Exists() && json.Unmarshal([]byte(input.Raw), &args) != nil:
		err = fmt.Errorf("invalid Claude connector arguments")
	default:
		err = mcpgateway.CheckToolCall(ctx, l.gate, entry.Tool, l.caller.Session, l.caller.Agent, json.RawMessage(input.Raw))
		if err == nil {
			raw, err = entry.Call(ctx, args)
		}
	}
	record := map[string]any{"type": "tool_result", "tool_use_id": id}
	if err != nil {
		record["is_error"] = true
		record["content"] = err.Error()
	} else {
		reply := ojson.ParseBytes(raw)
		var content []any
		for _, item := range reply.Get("content").Array() {
			switch item.Get("type").String() {
			case "text":
				content = append(content, map[string]any{"type": "text", "text": item.Get("text").String()})
			case "image":
				content = append(content, map[string]any{"type": "image", "source": map[string]any{
					"type": "base64", "media_type": item.Get("mimeType").String(), "data": item.Get("data").String(),
				}})
			case "resource":
				if l.remote[entry.Name] {
					content = append(content, resourceBlock(item.Get("resource")))
					continue
				}
				content = append(content, map[string]any{"type": "text", "text": item.Raw})
			default:
				content = append(content, map[string]any{"type": "text", "text": item.Raw})
			}
		}
		if len(content) > 0 {
			record["content"] = content
		} else if structured := reply.Get("structuredContent"); structured.Exists() {
			record["content"] = structured.Raw
		} else {
			record["content"] = "Connector returned no content."
		}
		if reply.Get("isError").Bool() {
			record["is_error"] = true
		}
	}
	l.ledger.record(l.caller, entry.Name, record["is_error"] != true)
	return marshal(record)
}

// resourceBlock keeps embedded binary content out of the context as raw base64: a PDF is passed as a document, and a
// type the Messages API cannot read is only named.
func resourceBlock(resource ojson.Result) map[string]any {
	if text := resource.Get("text"); text.Exists() {
		return map[string]any{"type": "text", "text": text.String()}
	}
	mimeType := resource.Get("mimeType").String()
	if mimeType == "application/pdf" {
		return map[string]any{"type": "document", "source": map[string]any{"type": "base64", "media_type": mimeType, "data": resource.Get("blob").String()}}
	}
	name := resource.Get("name").String()
	if name == "" {
		name = resource.Get("uri").String()
	}
	return map[string]any{"type": "text", "text": fmt.Sprintf("Binary content %q (%s) cannot be shown here.", name, mimeType)}
}

func wireToolAllowed(ctx context.Context, name string) bool {
	tracker, ok := ctx.Value(wireToolsKey{}).(*WireTools)
	if !ok {
		return false
	}
	names, _ := tracker.names.Load().(map[string]bool)
	return names[name]
}

func marshal(value any) json.RawMessage {
	raw, _ := json.Marshal(value)
	return raw
}

func clientToolIDs(content ojson.Result) []string {
	var ids []string
	for _, block := range content.Array() {
		if block.Get("type").String() == "tool_use" && block.Get("id").String() != "" {
			ids = append(ids, block.Get("id").String())
		}
	}
	sort.Strings(ids)
	return ids
}

func (l *LocalTools) mixedKey(ids []string) [32]byte {
	return sha256.Sum256([]byte(l.principal + "\x00" + strings.Join(ids, "\x00")))
}

func (l *LocalTools) saveMixed(ids []string, assistant, results []json.RawMessage, targets []mcpgateway.BoundTool) {
	if len(ids) == 0 {
		return
	}
	size := 0
	for _, blocks := range [][]json.RawMessage{l.rounds, assistant, results} {
		for _, block := range blocks {
			size += len(block)
		}
	}
	if size > mixedTurnsMaxBytes {
		log.Warnf("claude connectors: a turn of %d bytes is too large to keep, so the model will not see its connector calls again", size)
		return
	}
	now := time.Now()
	key := l.mixedKey(ids)
	g := l.gateway
	g.mu.Lock()
	defer g.mu.Unlock()
	g.dropTurn(key)
	total := size
	for other, turn := range g.mixed {
		if now.After(turn.expires) {
			g.dropTurn(other)
			continue
		}
		total += turn.size
	}
	for total > mixedTurnsMaxBytes {
		var oldestKey [32]byte
		var oldest time.Time
		for other, turn := range g.mixed {
			if oldest.IsZero() || turn.expires.Before(oldest) {
				oldestKey, oldest = other, turn.expires
			}
		}
		total -= g.mixed[oldestKey].size
		g.dropTurn(oldestKey)
	}
	g.mixed[key] = mixedTurn{
		targets:   append(slices.Clone(l.ran), targets...),
		prior:     slices.Clone(l.rounds),
		assistant: assistant,
		results:   results,
		size:      size,
		expires:   now.Add(mixedTurnTTL),
	}
	g.storeTurn(key, g.mixed[key])
}

// kept returns the turn saved for these client tool calls, and keeps it for longer.
func (l *LocalTools) kept(ids []string) (mixedTurn, bool) {
	key := l.mixedKey(ids)
	now := time.Now()
	g := l.gateway
	g.mu.Lock()
	defer g.mu.Unlock()
	turn, found := g.mixed[key]
	if !found || now.After(turn.expires) {
		return mixedTurn{}, false
	}
	turn.expires = now.Add(mixedTurnTTL)
	g.mixed[key] = turn
	g.touchTurn(key, now)
	return turn, true
}

// restoreMixed puts back into the history what the proxy did not show the client.
func (l *LocalTools) restoreMixed(doc *ojson.Doc) {
	messages := doc.Get("messages").Array()
	var out []json.RawMessage
	changed := false
	for i := 0; i < len(messages); i++ {
		restored, turn, ok := l.restored(messages, i)
		if !ok {
			out = append(out, json.RawMessage(messages[i].Raw))
			continue
		}
		out = append(out, turn.prior...)
		out = append(out, restored...)
		changed = true
		i++
	}
	if changed {
		_ = doc.SetRawBytes("messages", rawList(out))
	}
}

// keepMarkers puts the client's cache markers on the kept blocks that replace its own: on the same tool call, else on the
// last block that can hold one.
func keepMarkers(kept []json.RawMessage, sent ojson.Result) {
	for _, block := range sent.Array() {
		marker := block.Get(cacheMarker).Raw
		if marker == "" {
			continue
		}
		id := block.Get("id").String()
		at := slices.IndexFunc(kept, func(raw json.RawMessage) bool { return id != "" && ojson.GetBytes(raw, "id").String() == id })
		if at < 0 {
			placeMarker(kept, len(kept), marker)
		} else if markerOf(kept[at]) == "" {
			kept[at] = withMarker(kept[at], marker)
		}
	}
}

// restored returns the assistant and user messages that replace messages i and i+1, when a turn was kept for them.
func (l *LocalTools) restored(messages []ojson.Result, i int) ([]json.RawMessage, mixedTurn, bool) {
	if i+1 >= len(messages) || messages[i].Get("role").String() != "assistant" || messages[i+1].Get("role").String() != "user" {
		return nil, mixedTurn{}, false
	}
	ids := clientToolIDs(messages[i].Get("content"))
	if len(ids) == 0 {
		return nil, mixedTurn{}, false
	}
	turn, found := l.kept(ids)
	if !found {
		return nil, mixedTurn{}, false
	}
	answered := make(map[string]bool)
	results := slices.Clone(turn.results)
	for _, block := range messages[i+1].Get("content").Array() {
		if block.Get("type").String() == "tool_result" {
			answered[block.Get("tool_use_id").String()] = true
		}
		results = append(results, json.RawMessage(block.Raw))
	}
	for _, id := range ids {
		if !answered[id] {
			return nil, mixedTurn{}, false
		}
	}
	for _, entry := range turn.targets {
		if !entry.Authorized() {
			return nil, mixedTurn{}, false
		}
	}
	for _, name := range turn.names {
		if entry, ok := l.available[name]; !ok || !entry.Authorized() {
			return nil, mixedTurn{}, false
		}
	}
	assistant := slices.Clone(turn.assistant)
	keepMarkers(assistant, messages[i].Get("content"))
	return []json.RawMessage{rawMessage("assistant", assistant), rawMessage("user", results)}, turn, true
}
