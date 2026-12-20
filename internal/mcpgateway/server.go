// Package mcpgateway serves authenticated, stateless MCP tool catalogs.
package mcpgateway

import (
	"context"
	"errors"
	"io"
	"net/http"

	"github.com/MoeForge/moego/json"
)

const maxRequestBytes = 8 << 20

var ErrUnknownTool = errors.New("MCP tool is unavailable")

type Tool struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema"`
	Annotations json.RawMessage `json:"annotations,omitempty"`
}

// BoundTool is a tool discovered for a particular principal and account.
type BoundTool struct {
	Tool
	Authorized func() bool
	Call       func(context.Context, map[string]json.RawMessage) (json.RawMessage, error)
}

func Serve(w http.ResponseWriter, r *http.Request, serverName string, catalog func(context.Context) []Tool, call func(context.Context, string, map[string]json.RawMessage) (json.RawMessage, error)) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var msg struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequestBytes))
	if err := decoder.Decode(&msg); err != nil || msg.JSONRPC != "2.0" || decoder.Decode(new(any)) != io.EOF {
		writeRPC(w, nil, nil, -32600, "Invalid MCP request")
		return
	}
	if len(msg.ID) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	switch msg.Method {
	case "initialize":
		var params struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(msg.Params, &params)
		version := "2025-11-25"
		if params.ProtocolVersion == "2025-06-18" || params.ProtocolVersion == "2025-03-26" {
			version = params.ProtocolVersion
		}
		writeRPC(w, msg.ID, map[string]any{
			"protocolVersion": version,
			"serverInfo":      map[string]string{"name": serverName, "version": "1"},
			"capabilities":    map[string]any{"tools": map[string]any{}},
		}, 0, "")
	case "ping":
		writeRPC(w, msg.ID, map[string]any{}, 0, "")
	case "tools/list":
		writeRPC(w, msg.ID, map[string]any{"tools": catalog(r.Context())}, 0, "")
	case "tools/call":
		var args struct {
			Name      string                     `json:"name"`
			Arguments map[string]json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(msg.Params, &args); err != nil || args.Name == "" {
			writeRPC(w, msg.ID, nil, -32602, "Invalid MCP tool call")
			return
		}
		result, err := call(r.Context(), args.Name, args.Arguments)
		if err != nil {
			code := -32603
			if errors.Is(err, ErrUnknownTool) {
				code = -32602
			}
			writeRPC(w, msg.ID, nil, code, err.Error())
			return
		}
		writeRPC(w, msg.ID, result, 0, "")
	default:
		writeRPC(w, msg.ID, nil, -32601, "Unknown MCP method")
	}
}

func writeRPC(w http.ResponseWriter, id json.RawMessage, result any, code int, message string) {
	response := map[string]any{"jsonrpc": "2.0", "id": id}
	if code == 0 {
		response["result"] = result
	} else {
		response["error"] = map[string]any{"code": code, "message": message}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(response)
}
