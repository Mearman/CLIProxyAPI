// Package claudeconnectors exposes authorized Claude OAuth connectors as an MCP tool catalog.
package claudeconnectors

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/MoeForge/moego/json"
	"github.com/google/uuid"
)

const (
	catalogURL       = "https://api.anthropic.com/v1/mcp_servers?limit=1000&include_additional_installs=true"
	proxyURL         = "https://mcp-proxy.anthropic.com/v1/mcp/"
	artifactsURL     = "https://api.anthropic.com/api/artifacts/mcp"
	protocolVersion  = "2025-11-25"
	maxResponseBytes = 8 << 20
)

type connector struct {
	ID         string `json:"id"`
	Name       string `json:"display_name"`
	Eligible   bool   `json:"eligible"`
	Managed    bool   `json:"enterprise_managed"`
	Permission string `json:"default_max_permission"`
	Tools      []struct {
		Name       string `json:"name"`
		Permission string `json:"effective_max_permission"`
	} `json:"tools"`
}

func (c connector) allows(name string) bool {
	if !c.Eligible {
		return false
	}
	for _, tool := range c.Tools {
		if tool.Name == name {
			return tool.Permission == "allow"
		}
	}
	return !c.Managed && c.Permission == "allow"
}

type tool struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema"`
	Annotations json.RawMessage `json:"annotations,omitempty"`
}

type rpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  any             `json:"params,omitempty"`
}

type rpcReply struct {
	ID     json.RawMessage `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  json.RawMessage `json:"error"`
}

type session struct {
	endpoint  string
	clientID  string
	protocol  string
	sessionID string
}

func (s *session) initialize(ctx context.Context, client *http.Client, token string) error {
	s.protocol = protocolVersion
	if s.endpoint == artifactsURL {
		s.protocol = "2025-06-18"
	} else {
		s.clientID = uuid.NewString()
	}
	params := map[string]any{
		"protocolVersion": s.protocol,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]string{"name": "CLIProxyAPI", "version": "1"},
	}
	reply, sessionID, err := s.request(ctx, client, token, "initialize", params)
	if err != nil {
		return err
	}
	var result struct {
		Protocol string `json:"protocolVersion"`
	}
	if errDecode := json.Unmarshal(reply, &result); errDecode != nil || result.Protocol == "" {
		return fmt.Errorf("connector returned an invalid initialization result")
	}
	s.protocol = result.Protocol
	s.sessionID = sessionID
	_, _, err = s.request(ctx, client, token, "notifications/initialized", nil)
	return err
}

func (s *session) request(ctx context.Context, client *http.Client, token, method string, params any) (json.RawMessage, string, error) {
	msg := rpcMessage{JSONRPC: "2.0", Method: method, Params: params}
	if method != "notifications/initialized" {
		msg.ID = json.RawMessage("1")
	}
	body, err := json.Marshal(msg)
	if err != nil {
		return nil, "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Anthropic-Version", "2023-06-01")
	req.Header.Set("Mcp-Protocol-Version", s.protocol)
	if s.endpoint == artifactsURL {
		req.Header.Set("Anthropic-Beta", "oauth-2025-04-20")
		req.Header.Set("Mcp-Method", method)
		if method == "tools/call" {
			if fields, ok := params.(map[string]any); ok {
				if name, okName := fields["name"].(string); okName {
					req.Header.Set("Mcp-Name", name)
				}
			}
		}
	} else {
		req.Header.Set("X-Mcp-Client-Session-Id", s.clientID)
	}
	if s.sessionID != "" {
		req.Header.Set("Mcp-Session-Id", s.sessionID)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, "", fmt.Errorf("Claude connector HTTP %d", resp.StatusCode)
	}
	if len(msg.ID) == 0 {
		return nil, "", nil
	}
	var reply rpcReply
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		err = readEventReply(resp.Body, msg.ID, &reply)
	} else {
		err = json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(&reply)
	}
	if err != nil || !bytes.Equal(reply.ID, msg.ID) || len(reply.Result) == 0 || string(reply.Result) == "null" {
		return nil, "", fmt.Errorf("Claude connector returned no result for %s", method)
	}
	return reply.Result, resp.Header.Get("Mcp-Session-Id"), nil
}

func readEventReply(body io.Reader, id json.RawMessage, reply *rpcReply) error {
	scanner := bufio.NewScanner(io.LimitReader(body, maxResponseBytes))
	scanner.Buffer(make([]byte, 4096), maxResponseBytes)
	var event bytes.Buffer
	for scanner.Scan() {
		line := scanner.Bytes()
		if data, ok := bytes.CutPrefix(line, []byte("data:")); ok {
			event.Write(bytes.TrimPrefix(data, []byte(" ")))
			event.WriteByte('\n')
		}
		if len(line) == 0 && event.Len() != 0 {
			var candidate rpcReply
			if json.Unmarshal(event.Bytes(), &candidate) == nil && bytes.Equal(candidate.ID, id) {
				*reply = candidate
				return nil
			}
			event.Reset()
		}
	}
	return io.ErrUnexpectedEOF
}

func listConnectors(ctx context.Context, client *http.Client, token string) ([]connector, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, catalogURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Anthropic-Version", "2023-06-01")
	req.Header.Set("Anthropic-Beta", "mcp-servers-2025-12-04")
	req.Header.Set("Mcp-Protocol-Version", protocolVersion)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Claude connector discovery HTTP %d", resp.StatusCode)
	}
	var catalog struct {
		Data []connector `json:"data"`
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(&catalog)
	return catalog.Data, err
}

func connectorSession(id string) session {
	return session{endpoint: proxyURL + url.PathEscape(id)}
}
