package claudeconnectors

import (
	"bytes"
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

type cloudOperation uint8

const (
	cloudSessionList cloudOperation = iota + 1
	cloudSessionDetail
	cloudSessionEvents
	cloudSessionMessage
	cloudSessionArchive
	cloudEnvironmentList
	cloudSessionCreate
	cloudSessionRename
	cloudSessionRestore
	cloudSessionDelete
	cloudEnvironmentDetail
	cloudEnvironmentCreate
	cloudEnvironmentUpdate
	cloudEnvironmentArchive
	cloudEnvironmentDelete
	cloudRoutineList
	cloudRoutineDetail
	cloudRoutineRuns
	cloudEnvironmentCreateWithSetup
	cloudRunnerPools
	cloudEnvironmentUpdateSetup
	cloudRoutineCreate
	cloudRoutineUpdate
	cloudRoutineSetEnabled
	cloudRoutineRun
	cloudRoutineDelete
	cloudRoutineUpdatePrompt
	cloudRoutineClearConnectors
	cloudSessionCreateFromBundle
	cloudSessionCreateFromRepository
	cloudEnvironmentCreateShared
	cloudEnvironmentUpdateShared
	cloudEnvironmentArchiveShared
	cloudEnvironmentDeleteShared
	cloudUltrareviewLaunch
	cloudUltrareviewResult
	cloudUltrareviewPost
	cloudPullRequestSubscribe
	cloudPullRequestUnsubscribe
	cloudEnvironmentsURL = "https://api.anthropic.com/v1/environments"
	cloudSessionsURL     = "https://api.anthropic.com/v1/code/sessions"
)

const cloudPaginationProperties = `"limit":{"type":"integer","minimum":1,"maximum":100},"cursor":{"type":"string","maxLength":8192,"description":"Cursor from the previous page from the same account and tool"}`

func (read cloudOperation) inputSchema() json.RawMessage {
	switch read {
	case cloudRoutineCreate, cloudRoutineUpdate, cloudRoutineSetEnabled, cloudRoutineRun, cloudRoutineDelete, cloudRoutineUpdatePrompt, cloudRoutineClearConnectors:
		return read.routineWriteSchema()
	case cloudEnvironmentCreateWithSetup:
		return cloudEnvironmentSetupSchema
	case cloudEnvironmentUpdateSetup:
		return cloudEnvironmentUpdateSetupSchema
	case cloudRunnerPools:
		return json.RawMessage(`{"type":"object","additionalProperties":false}`)
	case cloudRoutineList, cloudRoutineDetail, cloudRoutineRuns:
		return read.routineSchema()
	case cloudEnvironmentDetail, cloudEnvironmentCreate, cloudEnvironmentUpdate, cloudEnvironmentArchive, cloudEnvironmentDelete,
		cloudEnvironmentCreateShared, cloudEnvironmentUpdateShared, cloudEnvironmentArchiveShared, cloudEnvironmentDeleteShared:
		return read.environmentSchema()
	case cloudEnvironmentList:
		return json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"include_archived":{"type":"boolean"},` + cloudPaginationProperties + `}}`)
	case cloudSessionCreateFromBundle:
		return cloudBundleLaunchSchema
	case cloudSessionCreateFromRepository:
		return cloudRepositoryLaunchSchema
	case cloudUltrareviewLaunch:
		return cloudUltrareviewLaunchSchema
	case cloudUltrareviewPost:
		return cloudUltrareviewPostSchema
	case cloudPullRequestSubscribe, cloudPullRequestUnsubscribe:
		return cloudPullRequestSchema
	case cloudSessionCreate:
		return json.RawMessage(`{"type":"object","additionalProperties":false,"required":["environment_id","title","text"],"properties":{"environment_id":{"type":"string"},"title":{"type":"string","minLength":1,"maxLength":256},"text":{"type":"string","minLength":1,"maxLength":262144},"model":{"type":"string","maxLength":128}}}`)
	case cloudSessionList:
		return json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{` + cloudPaginationProperties + `}}`)
	case cloudSessionDetail, cloudSessionArchive, cloudSessionRestore, cloudSessionDelete:
		return json.RawMessage(`{"type":"object","additionalProperties":false,"required":["session_id"],"properties":{"session_id":{"type":"string"}}}`)
	case cloudSessionRename:
		return json.RawMessage(`{"type":"object","additionalProperties":false,"required":["session_id","title"],"properties":{"session_id":{"type":"string"},"title":{"type":"string","minLength":1,"maxLength":256}}}`)
	case cloudSessionMessage:
		return json.RawMessage(`{"type":"object","additionalProperties":false,"required":["session_id","text"],"properties":{"session_id":{"type":"string"},"text":{"type":"string","minLength":1,"maxLength":262144},"message_id":{"type":"string","format":"uuid","description":"Reuse this UUID when retrying the same message"}}}`)
	default:
		return json.RawMessage(`{"type":"object","additionalProperties":false,"required":["session_id"],"properties":{"session_id":{"type":"string"},` + cloudPaginationProperties + `}}`)
	}
}

func validCloudSessionID(id string) bool {
	return validCloudResourceID(id, "session_", "cse_")
}

func validCloudResourceID(id string, prefixes ...string) bool {
	for _, prefix := range prefixes {
		if suffix, found := strings.CutPrefix(id, prefix); found {
			const valid = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
			return suffix != "" && len(suffix) <= 128 && strings.Trim(suffix, valid) == ""
		}
	}
	return false
}

func (read cloudOperation) endpoint(args map[string]json.RawMessage) (string, string, error) {
	identifier := ""
	query := make(url.Values)
	for name, raw := range args {
		switch name {
		case "session_id":
			if (read != cloudSessionDetail && read != cloudSessionEvents) || json.Unmarshal(raw, &identifier) != nil || !validCloudSessionID(identifier) {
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
			parameter := "cursor"
			if read == cloudEnvironmentList {
				parameter = "page"
			}
			query.Set(parameter, cursor)
		case "include_archived":
			var include *bool
			if read != cloudEnvironmentList || json.Unmarshal(raw, &include) != nil || include == nil {
				return "", "", fmt.Errorf("invalid Claude cloud archived-environment filter")
			}
			query.Set("include_archived", strconv.FormatBool(*include))
		default:
			return "", "", fmt.Errorf("unsupported Claude cloud session argument %q", name)
		}
	}
	endpoint := cloudSessionsURL
	if read == cloudEnvironmentList {
		endpoint = cloudEnvironmentsURL
	}
	if read == cloudSessionDetail || read == cloudSessionEvents {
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

func fetchCloudJSON(ctx context.Context, client *http.Client, operation cloudOperation, method, endpoint, token, organization string, body []byte) (ojson.Result, error) {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return ojson.Result{}, fmt.Errorf("could not build Claude cloud request")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	if len(body) != 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Anthropic-Version", "2023-06-01")
	req.Header.Set("Anthropic-Beta", "ccr-byoc-2025-07-29")
	if operation.isRoutine() || operation.isRoutineWrite() {
		req.Header.Set("Anthropic-Beta", "ccr-byoc-2025-07-29,ccr-triggers-2026-01-30")
	}
	if operation == cloudEnvironmentList || operation.isEnvironmentManagement() {
		req.Header.Set("Anthropic-Version", "2026-10-21")
		req.Header.Set("Anthropic-Beta", "managed-agents-2026-04-01")
	}
	req.Header.Set("X-Organization-UUID", organization)
	response, err := client.Do(req)
	if err != nil {
		return ojson.Result{}, fmt.Errorf("Claude cloud request failed")
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return ojson.Result{}, fmt.Errorf("Claude cloud request failed with HTTP %d", response.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err == nil && len(raw) == 0 && (operation == cloudSessionDelete || operation == cloudRoutineDelete || (method == http.MethodPost && response.StatusCode == http.StatusNoContent)) {
		return ojson.Parse("{}"), nil
	}
	if err != nil || len(raw) > maxResponseBytes || !json.Valid(raw) {
		return ojson.Result{}, fmt.Errorf("invalid Claude cloud response")
	}
	doc := ojson.ParseBytes(raw)
	if !doc.IsObject() || doc.Get("error").Exists() {
		return ojson.Result{}, fmt.Errorf("invalid Claude cloud response")
	}
	return doc, nil
}

func invokeCloudSession(ctx context.Context, client *http.Client, auth *coreauth.Auth, token string, read cloudOperation, args map[string]json.RawMessage, stillAuthorized func() bool) (json.RawMessage, error) {
	if read.isRoutineWrite() {
		return writeCloudRoutine(ctx, client, auth, token, read, args, stillAuthorized)
	}
	if read.isRoutine() {
		return invokeCloudRoutine(ctx, client, auth, token, read, args, stillAuthorized)
	}
	if read.isEnvironmentManagement() {
		return invokeCloudEnvironment(ctx, client, auth, token, read, args, stillAuthorized)
	}
	switch read {
	case cloudUltrareviewLaunch:
		return launchCloudUltrareview(ctx, client, auth, token, args, stillAuthorized)
	case cloudUltrareviewPost:
		return postCloudUltrareview(ctx, client, auth, token, args, stillAuthorized)
	case cloudPullRequestSubscribe, cloudPullRequestUnsubscribe:
		return changeCloudPullRequestSubscription(ctx, client, auth, token, read, args, stillAuthorized)
	case cloudUltrareviewResult:
		return readCloudUltrareview(ctx, client, auth, token, args, stillAuthorized)
	case cloudSessionCreate, cloudSessionCreateFromBundle, cloudSessionCreateFromRepository:
		return launchCloudSession(ctx, client, auth, token, read, args, stillAuthorized)
	case cloudEnvironmentCreateWithSetup:
		return createCloudEnvironmentWithSetup(ctx, client, auth, token, args, stillAuthorized)
	case cloudEnvironmentUpdateSetup:
		return updateCloudEnvironmentSetup(ctx, client, auth, token, args, stillAuthorized)
	case cloudRunnerPools:
		return listCloudRunnerPools(ctx, client, auth, token, args, stillAuthorized)
	case cloudSessionMessage, cloudSessionArchive, cloudSessionRename, cloudSessionRestore, cloudSessionDelete:
		return writeCloudSession(ctx, client, auth, token, read, args, stillAuthorized)
	}
	endpoint, identifier, err := read.endpoint(args)
	if err != nil {
		return nil, err
	}
	profile, err := verifySubscriptionProfile(ctx, client, auth, token)
	if err != nil {
		return nil, err
	}
	if !stillAuthorized() {
		return nil, fmt.Errorf("Claude cloud access was revoked")
	}
	doc, err := fetchCloudJSON(ctx, client, read, http.MethodGet, endpoint, token, profile.Organization.UUID, nil)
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
		return accountToolResult(cloudSessionFields(doc))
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
		case cloudEnvironmentList:
			if !validCloudResourceID(item.Get("id").String(), "env_", "ccpool_") {
				return nil, fmt.Errorf("Claude cloud returned an unexpected environment ID")
			}
			environment := cloudScalarFields(item, "id", "name", "description", "scope", "state", "created_at", "updated_at", "archived_at")
			if kind := item.Get("config.type").String(); kind != "" {
				environment["kind"] = kind
			}
			page = append(page, environment)
		}
	}
	result := map[string]any{"data": page}
	cursorField := "next_cursor"
	if read == cloudEnvironmentList {
		cursorField = "next_page"
	}
	if cursor := doc.Get(cursorField); cursor.Type == ojson.String && cursor.String() != "" {
		result["next_cursor"] = cursor.String()
	}
	return accountToolResult(result)
}

func cloudScalarFields(record ojson.Result, keys ...string) map[string]any {
	fields := make(map[string]any)
	for _, key := range keys {
		if value := record.Get(key); value.Exists() && !value.IsObject() && !value.IsArray() {
			fields[key] = json.RawMessage(value.Raw)
		}
	}
	return fields
}

func cloudSessionFields(session ojson.Result) map[string]any {
	return cloudScalarFields(session, "id", "title", "status", "status_bucket", "created_at", "updated_at", "last_event_at",
		"environment_id", "environment_kind", "connection_status", "worker_status", "unread",
		"foreground_active", "user_message_count")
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
