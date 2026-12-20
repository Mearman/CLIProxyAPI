package claudeconnectors

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

type cloudRead uint8

const (
	cloudSessionList cloudRead = iota + 1
	cloudSessionDetail
	cloudSessionEvents
	cloudSessionsURL = "https://api.anthropic.com/v1/code/sessions"
)

const cloudPaginationProperties = `"limit":{"type":"integer","minimum":1,"maximum":100},"cursor":{"type":"string","maxLength":8192,"description":"Cursor from the previous page from the same account and tool"}`

func (read cloudRead) inputSchema() json.RawMessage {
	switch read {
	case cloudSessionList:
		return json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{` + cloudPaginationProperties + `}}`)
	case cloudSessionDetail:
		return json.RawMessage(`{"type":"object","additionalProperties":false,"required":["session_id"],"properties":{"session_id":{"type":"string"}}}`)
	default:
		return json.RawMessage(`{"type":"object","additionalProperties":false,"required":["session_id"],"properties":{"session_id":{"type":"string"},` + cloudPaginationProperties + `}}`)
	}
}

func validCloudSessionID(id string) bool {
	for _, prefix := range []string{"session_", "cse_"} {
		if suffix, found := strings.CutPrefix(id, prefix); found {
			const valid = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
			return suffix != "" && len(suffix) <= 128 && strings.Trim(suffix, valid) == ""
		}
	}
	return false
}

func (read cloudRead) endpoint(args map[string]json.RawMessage) (string, string, error) {
	identifier := ""
	query := make(url.Values)
	for name, raw := range args {
		switch name {
		case "session_id":
			if read == cloudSessionList || json.Unmarshal(raw, &identifier) != nil || !validCloudSessionID(identifier) {
				return "", "", fmt.Errorf("invalid Claude cloud session ID")
			}
		case "limit":
			var limit int
			if read == cloudSessionDetail || json.Unmarshal(raw, &limit) != nil || limit < 1 || limit > 100 {
				return "", "", fmt.Errorf("invalid Claude cloud page size")
			}
			query.Set("limit", strconv.Itoa(limit))
		case "cursor":
			var cursor string
			if read == cloudSessionDetail || json.Unmarshal(raw, &cursor) != nil || cursor == "" || len(cursor) > 8192 {
				return "", "", fmt.Errorf("invalid Claude cloud page cursor")
			}
			query.Set("cursor", cursor)
		default:
			return "", "", fmt.Errorf("unsupported Claude cloud session argument %q", name)
		}
	}
	endpoint := cloudSessionsURL
	if read != cloudSessionList {
		if identifier == "" {
			return "", "", fmt.Errorf("Claude cloud session ID is required")
		}
		endpoint += "/" + identifier
	}
	if read == cloudSessionEvents {
		endpoint += "/events"
	}
	if read != cloudSessionDetail {
		if !query.Has("limit") {
			query.Set("limit", "20")
		}
		endpoint += "?" + query.Encode()
	}
	return endpoint, identifier, nil
}

func fetchCloudJSON(ctx context.Context, client *http.Client, endpoint, token, organization string) (ojson.Result, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return ojson.Result{}, fmt.Errorf("could not build Claude cloud request")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Anthropic-Version", "2023-06-01")
	req.Header.Set("Anthropic-Beta", "ccr-byoc-2025-07-29")
	req.Header.Set("X-Organization-UUID", organization)
	response, err := client.Do(req)
	if err != nil {
		return ojson.Result{}, fmt.Errorf("Claude cloud request failed")
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return ojson.Result{}, fmt.Errorf("Claude cloud request failed with HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil || len(body) > maxResponseBytes || !json.Valid(body) {
		return ojson.Result{}, fmt.Errorf("invalid Claude cloud response")
	}
	doc := ojson.ParseBytes(body)
	if !doc.IsObject() || doc.Get("error").Exists() {
		return ojson.Result{}, fmt.Errorf("invalid Claude cloud response")
	}
	return doc, nil
}

func readCloudSession(ctx context.Context, client *http.Client, auth *coreauth.Auth, token string, read cloudRead, args map[string]json.RawMessage) (json.RawMessage, error) {
	endpoint, identifier, err := read.endpoint(args)
	if err != nil {
		return nil, err
	}
	profile, err := verifySubscriptionProfile(ctx, client, auth, token)
	if err != nil {
		return nil, err
	}
	doc, err := fetchCloudJSON(ctx, client, endpoint, token, profile.Organization.UUID)
	if err != nil {
		return nil, err
	}
	if read == cloudSessionDetail {
		if nested := doc.Get("response_shape"); nested.IsObject() {
			doc = nested
		}
		if doc.Get("id").String() != identifier {
			return nil, fmt.Errorf("Claude cloud response did not match the requested session")
		}
		return accountReadResult(cloudSessionFields(doc))
	}
	if !doc.Get("data").IsArray() {
		return nil, fmt.Errorf("Claude cloud response did not contain a page")
	}
	page := make([]map[string]any, 0)
	for _, item := range doc.Get("data").Array() {
		switch read {
		case cloudSessionList:
			if !validCloudSessionID(item.Get("id").String()) {
				return nil, fmt.Errorf("Claude cloud list returned an unexpected session ID")
			}
			page = append(page, cloudSessionFields(item))
		case cloudSessionEvents:
			page = append(page, cloudEventFields(item))
		}
	}
	result := map[string]any{"data": page}
	if cursor := doc.Get("next_cursor"); cursor.Type == ojson.String && cursor.String() != "" {
		result["next_cursor"] = cursor.String()
	}
	return accountReadResult(result)
}

func cloudSessionFields(session ojson.Result) map[string]any {
	fields := map[string]any{}
	for _, key := range []string{
		"id", "title", "status", "status_bucket", "created_at", "updated_at", "last_event_at",
		"environment_id", "environment_kind", "connection_status", "worker_status", "unread",
		"foreground_active", "user_message_count",
	} {
		if value := session.Get(key); value.Exists() && !value.IsObject() && !value.IsArray() {
			fields[key] = json.RawMessage(value.Raw)
		}
	}
	return fields
}

func cloudEventFields(event ojson.Result) map[string]any {
	fields := map[string]any{}
	for _, key := range []string{"event_id", "sequence_num", "created_at", "event_type"} {
		if value := event.Get(key); value.Exists() && !value.IsObject() && !value.IsArray() {
			fields[key] = json.RawMessage(value.Raw)
		}
	}
	payload := event.Get("payload")
	switch payload.Get("type").String() {
	case "user", "assistant":
		message := payload.Get("message")
		if content := message.Get("content"); content.IsArray() || content.Type == ojson.String {
			fields["message"] = map[string]any{"role": payload.Get("type").String(), "content": json.RawMessage(content.Raw)}
		}
	case "result":
		if result := payload.Get("result"); result.Type == ojson.String {
			fields["result"] = result.String()
		}
	}
	return fields
}
