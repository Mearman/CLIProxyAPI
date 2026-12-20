package account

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
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor/helps"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

const (
	codexCloudEnvironments = "cliproxy/cloud/environments"
	codexCloudTasks        = "cliproxy/cloud/tasks"
	codexCloudTask         = "cliproxy/cloud/task"
	codexCloudTranscript   = "cliproxy/cloud/transcript"
	codexCloudBase         = "https://chatgpt.com/backend-api/wham"
)

type codexCloudRequest struct {
	method string
	path   string
	taskID string
}

func cloudReadSchema(method string) json.RawMessage {
	switch method {
	case codexCloudEnvironments, codexWorkspaceConfiguration, codexAccountSettings:
		return json.RawMessage(`{"type":"object","additionalProperties":false}`)
	case codexCloudTasks:
		return json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"limit":{"type":"integer","minimum":1,"maximum":100},"cursor":{"type":"string","maxLength":8192}}}`)
	case codexCloudTask, codexCloudTranscript:
		return json.RawMessage(`{"type":"object","additionalProperties":false,"required":["task_id"],"properties":{"task_id":{"type":"string"}}}`)
	default:
		return nil
	}
}

func cloudReadParams(method string, args map[string]json.RawMessage) (codexCloudRequest, error) {
	request := codexCloudRequest{method: method}
	if path := workspaceReadPath(method); path != "" {
		if len(args) != 0 {
			return request, fmt.Errorf("Codex workspace read does not accept arguments")
		}
		request.path = path
		return request, nil
	}
	switch method {
	case codexCloudEnvironments:
		if len(args) != 0 {
			return request, fmt.Errorf("Codex Cloud environment listing does not accept arguments")
		}
		request.path = "/environments"
	case codexCloudTasks:
		values := url.Values{"limit": {"20"}}
		for key, raw := range args {
			switch key {
			case "limit":
				var limit int
				if json.Unmarshal(raw, &limit) != nil || limit < 1 || limit > 100 {
					return request, fmt.Errorf("invalid Codex Cloud task page size")
				}
				values.Set(key, strconv.Itoa(limit))
			case "cursor":
				var cursor string
				if json.Unmarshal(raw, &cursor) != nil || cursor == "" || len(cursor) > 8192 {
					return request, fmt.Errorf("invalid Codex Cloud task cursor")
				}
				values.Set(key, cursor)
			default:
				return request, fmt.Errorf("unsupported Codex Cloud task argument %q", key)
			}
		}
		request.path = "/tasks?" + values.Encode()
	case codexCloudTask, codexCloudTranscript:
		if len(args) != 1 || json.Unmarshal(args["task_id"], &request.taskID) != nil || !validCodexCloudTaskID(request.taskID) {
			return request, fmt.Errorf("invalid Codex Cloud task ID")
		}
		request.path = "/tasks/" + request.taskID
		if method == codexCloudTranscript {
			request.path += "/turns"
		}
	default:
		return request, fmt.Errorf("unsupported Codex Cloud operation")
	}
	return request, nil
}

func validCodexCloudTaskID(id string) bool {
	suffix, found := strings.CutPrefix(id, "task_")
	const characters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
	return found && suffix != "" && len(suffix) <= 128 && strings.Trim(suffix, characters) == ""
}

func queryCodexCloud(ctx context.Context, cfg *config.SDKConfig, credential *coreauth.Auth, request codexCloudRequest) (json.RawMessage, error) {
	client := helps.NewProxyAwareHTTPClient(ctx, &config.Config{SDKConfig: *cfg}, credential, 0)
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return fetchCodexCloud(ctx, client, credential, request)
}

func fetchCodexCloud(ctx context.Context, client *http.Client, credential *coreauth.Auth, request codexCloudRequest) (json.RawMessage, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, codexCloudBase+request.path, nil)
	if err != nil {
		return nil, fmt.Errorf("could not create Codex provider read request")
	}
	token, _ := credential.Metadata["access_token"].(string)
	workspace, _ := credential.Metadata["account_id"].(string)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("ChatGPT-Account-Id", workspace)
	req.Header.Set("Accept", "application/json")
	response, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("Codex provider read failed")
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Codex provider read failed with HTTP %d", response.StatusCode)
	}
	const maxCloudResponseBytes = 8 << 20
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxCloudResponseBytes+1))
	if err != nil || len(raw) > maxCloudResponseBytes || !json.Valid(raw) {
		return nil, fmt.Errorf("invalid Codex provider response")
	}
	return projectCodexCloud(request, ojson.ParseBytes(raw))
}

func projectCodexCloud(request codexCloudRequest, doc ojson.Result) (json.RawMessage, error) {
	switch request.method {
	case codexWorkspaceConfiguration:
		return managedWorkspaceConfiguration(doc)
	case codexAccountSettings:
		return codexAccountPreferences(doc)
	case codexCloudEnvironments:
		if !doc.IsArray() {
			return nil, fmt.Errorf("Codex Cloud response did not contain an environment list")
		}
		items := make([]map[string]json.RawMessage, 0)
		for _, environment := range doc.Array() {
			items = append(items, codexCloudScalars(environment, "id", "label", "description", "created_at", "is_pinned", "task_count"))
		}
		return json.Marshal(map[string]any{"data": items})
	case codexCloudTask:
		task := doc.Get("task")
		if task.Get("id").String() != request.taskID {
			return nil, fmt.Errorf("Codex Cloud response did not match the requested task")
		}
		result := map[string]any{"task": codexCloudTaskFields(task)}
		for _, key := range []string{"current_user_turn", "current_assistant_turn", "current_diff_task_turn"} {
			if turn := doc.Get(key); turn.IsObject() {
				result[key] = codexCloudTurnFields(turn)
			}
		}
		return json.Marshal(result)
	case codexCloudTranscript:
		return projectCodexCloudTranscript(request.taskID, doc)
	case codexCloudTasks:
		if !doc.Get("items").IsArray() {
			return nil, fmt.Errorf("Codex Cloud response did not contain a task page")
		}
		items := make([]map[string]any, 0)
		for _, item := range doc.Get("items").Array() {
			task := item.Get("task")
			if !validCodexCloudTaskID(task.Get("id").String()) {
				return nil, fmt.Errorf("Codex Cloud list returned an invalid task ID")
			}
			items = append(items, map[string]any{"task": codexCloudTaskFields(task), "turn": codexCloudTurnFields(item.Get("turn"))})
		}
		result := map[string]any{"data": items}
		if cursor := doc.Get("cursor"); cursor.Type == ojson.String && cursor.String() != "" {
			result["next_cursor"] = cursor.String()
		}
		return json.Marshal(result)
	default:
		return nil, fmt.Errorf("unsupported Codex Cloud operation")
	}
}

func codexCloudTaskFields(task ojson.Result) map[string]json.RawMessage {
	return codexCloudScalars(task, "id", "title", "archived", "created_at", "current_turn_id", "has_unread_turn", "task_status_display")
}

func codexCloudTurnFields(turn ojson.Result) map[string]json.RawMessage {
	return codexCloudScalars(turn, "id", "role", "type", "created_at", "turn_status", "model_version", "environment_id", "branch_name")
}

func codexCloudScalars(document ojson.Result, fields ...string) map[string]json.RawMessage {
	result := make(map[string]json.RawMessage, len(fields))
	for _, field := range fields {
		value := document.Get(field)
		if value.Exists() && !value.IsObject() && !value.IsArray() {
			result[field] = json.RawMessage(value.Raw)
		}
	}
	return result
}
