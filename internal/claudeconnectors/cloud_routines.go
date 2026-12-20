package claudeconnectors

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

const cloudRoutinesURL = "https://api.anthropic.com/v1/code/triggers"

func (operation cloudOperation) isRoutine() bool {
	return operation >= cloudRoutineList && operation <= cloudRoutineRuns
}

func (operation cloudOperation) routineSchema() json.RawMessage {
	switch operation {
	case cloudRoutineList:
		return json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{` + cloudPaginationProperties + `}}`)
	case cloudRoutineDetail:
		return json.RawMessage(`{"type":"object","additionalProperties":false,"required":["trigger_id"],"properties":{"trigger_id":{"type":"string"}}}`)
	default:
		return json.RawMessage(`{"type":"object","additionalProperties":false,"required":["trigger_id"],"properties":{"trigger_id":{"type":"string"},` + cloudPaginationProperties + `}}`)
	}
}

func (operation cloudOperation) routineParams(args map[string]json.RawMessage) (string, url.Values, error) {
	var id string
	query := url.Values{"limit": {"20"}}
	for name, raw := range args {
		switch name {
		case "trigger_id":
			if operation == cloudRoutineList || json.Unmarshal(raw, &id) != nil || !validCloudResourceID(id, "trig_") {
				return "", nil, fmt.Errorf("invalid Claude scheduled task ID")
			}
		case "limit":
			var limit int
			if operation == cloudRoutineDetail || json.Unmarshal(raw, &limit) != nil || limit < 1 || limit > 100 {
				return "", nil, fmt.Errorf("invalid Claude scheduled task page size")
			}
			query.Set(name, strconv.Itoa(limit))
		case "cursor":
			var cursor string
			if operation == cloudRoutineDetail || json.Unmarshal(raw, &cursor) != nil || cursor == "" || len(cursor) > 8192 {
				return "", nil, fmt.Errorf("invalid Claude scheduled task cursor")
			}
			query.Set(name, cursor)
		default:
			return "", nil, fmt.Errorf("unsupported Claude scheduled task argument %q", name)
		}
	}
	if operation != cloudRoutineList && id == "" {
		return "", nil, fmt.Errorf("Claude scheduled task ID is required")
	}
	return id, query, nil
}

func invokeCloudRoutine(ctx context.Context, client *http.Client, auth *coreauth.Auth, token string, operation cloudOperation, args map[string]json.RawMessage, stillAuthorized func() bool) (json.RawMessage, error) {
	id, query, err := operation.routineParams(args)
	if err != nil {
		return nil, err
	}
	profile, err := verifySubscriptionProfile(ctx, client, auth, token)
	if err != nil {
		return nil, err
	}
	if !stillAuthorized() {
		return nil, fmt.Errorf("Claude scheduled task access was revoked")
	}
	org := profile.Organization.UUID
	if id != "" {
		doc, err := fetchCloudJSON(ctx, client, operation, http.MethodGet, cloudRoutinesURL+"/"+id, token, org, nil)
		if err != nil {
			return nil, err
		}
		routine := doc.Get("trigger")
		if routine.Get("id").String() != id {
			return nil, fmt.Errorf("Claude scheduled task response did not match the requested ID")
		}
		if operation == cloudRoutineDetail {
			return accountToolResult(cloudRoutineFields(routine))
		}
		if !stillAuthorized() {
			return nil, fmt.Errorf("Claude scheduled task access was revoked")
		}
	}
	endpoint := cloudRoutinesURL
	if operation == cloudRoutineRuns {
		endpoint = cloudSessionsURL
		query.Set("trigger_id", id)
	}
	doc, err := fetchCloudJSON(ctx, client, operation, http.MethodGet, endpoint+"?"+query.Encode(), token, org, nil)
	if err != nil {
		return nil, err
	}
	if !doc.Get("data").IsArray() {
		return nil, fmt.Errorf("Claude scheduled task response did not contain a page")
	}
	page := make([]map[string]any, 0)
	for _, item := range doc.Get("data").Array() {
		if operation == cloudRoutineRuns {
			if !validCloudSessionID(item.Get("id").String()) {
				return nil, fmt.Errorf("Claude scheduled task returned an unexpected run ID")
			}
			page = append(page, cloudSessionFields(item))
			continue
		}
		if !validCloudResourceID(item.Get("id").String(), "trig_") {
			return nil, fmt.Errorf("Claude scheduled task list returned an unexpected ID")
		}
		page = append(page, cloudRoutineFields(item))
	}
	result := map[string]any{"data": page}
	if cursor := doc.Get("next_cursor"); cursor.Type == ojson.String && cursor.String() != "" {
		result["next_cursor"] = cursor.String()
	}
	if hasMore := doc.Get("has_more"); hasMore.Type == ojson.True || hasMore.Type == ojson.False {
		result["has_more"] = hasMore.Bool()
	}
	return accountToolResult(result)
}

func cloudRoutineFields(routine ojson.Result) map[string]any {
	return cloudScalarFields(routine, "id", "name", "enabled", "derived_state", "cron_expression", "run_once_at", "next_run_at",
		"last_fired_at", "created_at", "updated_at", "ended_reason", "suspension_reason")
}
