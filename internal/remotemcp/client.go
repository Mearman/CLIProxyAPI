package remotemcp

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/mcpgateway"
)

const (
	protocolVersion  = "2025-11-25"
	maxResponseBytes = 16 << 20
	maxErrorBytes    = 2 << 10
)

type session struct {
	client    *http.Client
	url       string
	token     string
	sessionID string
	protocol  string
}

func openSession(ctx context.Context, client *http.Client, url, token string) (*session, error) {
	s := &session{client: client, url: url, token: token, protocol: protocolVersion}
	raw, err := s.request(ctx, "initialize", map[string]any{
		"protocolVersion": protocolVersion, "capabilities": map[string]any{},
		"clientInfo": map[string]string{"name": "CLIProxyAPI", "version": "1"},
	}, false)
	if err != nil {
		return nil, err
	}
	var result struct {
		Protocol string `json:"protocolVersion"`
	}
	if err = json.Unmarshal(raw, &result); err != nil || result.Protocol == "" {
		return nil, errors.New("MCP server returned an invalid initialization result")
	}
	s.protocol = result.Protocol
	_, err = s.request(ctx, "notifications/initialized", nil, true)
	return s, err
}

func (s *session) tools(ctx context.Context) ([]mcpgateway.Tool, error) {
	var tools []mcpgateway.Tool
	seen := make(map[string]bool)
	cursor := ""
	for {
		params := map[string]string{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		raw, err := s.request(ctx, "tools/list", params, false)
		if err != nil {
			return nil, err
		}
		var page struct {
			Tools      []mcpgateway.Tool `json:"tools"`
			NextCursor string            `json:"nextCursor"`
		}
		if err = json.Unmarshal(raw, &page); err != nil {
			return nil, err
		}
		tools = append(tools, page.Tools...)
		if cursor = page.NextCursor; cursor == "" {
			return tools, nil
		}
		if seen[cursor] {
			return nil, errors.New("MCP server repeated a tool-list cursor")
		}
		seen[cursor] = true
	}
}

func (s *session) call(ctx context.Context, name string, arguments map[string]json.RawMessage) (json.RawMessage, error) {
	if arguments == nil {
		arguments = map[string]json.RawMessage{}
	}
	return s.request(ctx, "tools/call", map[string]any{"name": name, "arguments": arguments}, false)
}

func (s *session) request(ctx context.Context, method string, params any, notification bool) (json.RawMessage, error) {
	msg := map[string]any{"jsonrpc": "2.0", "method": method}
	if params != nil {
		msg["params"] = params
	}
	if !notification {
		msg["id"] = 1
	}
	body, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Mcp-Protocol-Version", s.protocol)
	if s.sessionID != "" {
		req.Header.Set("Mcp-Session-Id", s.sessionID)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("MCP %s: %w", method, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Google explains a disabled API or a missing scope in the body, which holds no credential.
		detail, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBytes))
		return nil, fmt.Errorf("MCP %s: HTTP %d: %s", method, resp.StatusCode, strings.ReplaceAll(strings.TrimSpace(string(detail)), s.token, "[redacted]"))
	}
	if id := resp.Header.Get("Mcp-Session-Id"); id != "" {
		s.sessionID = id
	}
	if notification {
		return nil, nil
	}
	var reply struct {
		ID     json.RawMessage `json:"id"`
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	limited := io.LimitReader(resp.Body, maxResponseBytes)
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		scanner := bufio.NewScanner(limited)
		scanner.Buffer(make([]byte, 64<<10), maxResponseBytes)
		var data []byte
		for scanner.Scan() {
			line := scanner.Text()
			if rest, ok := strings.CutPrefix(line, "data:"); ok {
				data = append(data, strings.TrimPrefix(rest, " ")...)
				continue
			}
			if line != "" || len(data) == 0 {
				continue
			}
			// A stream may carry notifications before the response, which is the message with the request's ID.
			if json.Unmarshal(data, &reply) == nil && string(reply.ID) == "1" {
				break
			}
			data = data[:0]
		}
		if string(reply.ID) != "1" && len(data) > 0 {
			_ = json.Unmarshal(data, &reply)
		}
		err = scanner.Err()
	} else {
		err = json.NewDecoder(limited).Decode(&reply)
	}
	if err != nil || string(reply.ID) != "1" {
		return nil, fmt.Errorf("MCP %s: unreadable response", method)
	}
	if reply.Error != nil {
		return nil, fmt.Errorf("MCP %s: %s", method, reply.Error.Message)
	}
	return reply.Result, nil
}
