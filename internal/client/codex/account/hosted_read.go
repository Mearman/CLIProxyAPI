package account

import (
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
)

const hostedAppServer = "codex_apps"

type hostedReadRequest struct {
	query     string
	name      string
	arguments json.RawMessage
	allowed   []string
}

func exactHostedReadGrants(grants []string) []string {
	var names []string
	for _, grant := range grants {
		name, ok := strings.CutPrefix(grant, hostedReadGrant+"/")
		if ok && name != "" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return slices.Compact(names)
}

func (r hostedReadRequest) permits(name string) bool {
	return r.allowed == nil || slices.Contains(r.allowed, name)
}

func hostedReadParams(method string, args map[string]json.RawMessage) (hostedReadRequest, error) {
	var req hostedReadRequest
	if method == listHostedReads {
		if raw, hasQuery := args["query"]; len(args) > 1 || (len(args) == 1 &&
			(!hasQuery || json.Unmarshal(raw, &req.query) != nil || len(req.query) > 256)) {
			return req, fmt.Errorf("invalid hosted app discovery query")
		}
		return req, nil
	}
	if len(args) != 2 || json.Unmarshal(args["tool"], &req.name) != nil ||
		strings.TrimSpace(req.name) == "" || len(req.name) > 256 || !ojson.ParseBytes(args["arguments"]).IsObject() {
		return req, fmt.Errorf("hosted app reads require a tool name and an arguments object")
	}
	req.arguments = args["arguments"]
	return req, nil
}

func (r *appRPC) hostedRead(method string, params hostedReadRequest) (json.RawMessage, error) {
	result, err := r.request("thread/start", map[string]bool{"ephemeral": true})
	thread := ojson.GetBytes(result, "thread.id").String()
	if err != nil || thread == "" {
		return nil, errAppServer
	}
	result, err = r.request("mcpServerStatus/list", map[string]string{
		"threadId": thread, "serverName": hostedAppServer, "detail": "toolsAndAuthOnly",
	})
	if err != nil {
		return nil, err
	}
	tools := hostedReadTools(result)
	maps.DeleteFunc(tools, func(name string, _ ojson.Result) bool { return !params.permits(name) })
	if method == listHostedReads {
		return describeHostedReads(tools, params.query)
	}
	if _, found := tools[params.name]; !found {
		return nil, fmt.Errorf("hosted app tool is unavailable or not read-only")
	}
	result, err = r.request("mcpServer/tool/call", map[string]any{
		"threadId": thread, "server": hostedAppServer, "tool": params.name, "arguments": params.arguments,
	})
	if err != nil {
		return nil, err
	}
	doc := ojson.ParseBytes(result)
	public := make(map[string]json.RawMessage)
	for _, key := range []string{"content", "structuredContent", "isError"} {
		if field := doc.Get(key); field.Exists() {
			public[key] = json.RawMessage(field.Raw)
		}
	}
	return json.Marshal(public)
}

func hostedReadTools(result json.RawMessage) map[string]ojson.Result {
	tools := make(map[string]ojson.Result)
	for _, server := range ojson.GetBytes(result, "data").Array() {
		if server.Get("name").String() != hostedAppServer {
			continue
		}
		for name, tool := range server.Get("tools").Map() {
			destructive := tool.Get("annotations.destructiveHint")
			if name != "" && tool.Get("inputSchema").IsObject() && tool.Get("annotations.readOnlyHint").Type == ojson.True &&
				(!destructive.Exists() || destructive.Type == ojson.False) {
				tools[name] = tool
			}
		}
	}
	return tools
}

func describeHostedReads(tools map[string]ojson.Result, query string) (json.RawMessage, error) {
	query = strings.ToLower(query)
	names := make([]string, 0, len(tools))
	for name, tool := range tools {
		if strings.Contains(strings.ToLower(name), query) ||
			strings.Contains(strings.ToLower(tool.Get("description").String()), query) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	descriptions := make([]map[string]any, 0, len(names))
	for _, name := range names {
		tool := tools[name]
		descriptions = append(descriptions, map[string]any{
			"name": name, "description": tool.Get("description").String(),
			"inputSchema": json.RawMessage(tool.Get("inputSchema").Raw),
		})
	}
	return json.Marshal(map[string]any{"tools": descriptions})
}
