package claudeconnectors

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/google/uuid"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func (op cloudOperation) isRoutineWrite() bool {
	return op >= cloudRoutineCreate && op <= cloudRoutineClearConnectors
}

func (op cloudOperation) routineWriteSchema() json.RawMessage {
	const name = `"name":{"type":"string","minLength":1,"maxLength":256}`
	const schedule = `"cron_expression":{"type":"string","description":"Five-field cron, UTC by default, or prefix with CRON_TZ=Region/City"},"run_once_at":{"type":"string","format":"date-time"}`
	const id = `"trigger_id":{"type":"string"}`
	switch op {
	case cloudRoutineCreate:
		return json.RawMessage(`{"type":"object","additionalProperties":false,"required":["name","environment_id","text"],"properties":{` + name + `,` + schedule + `,"environment_id":{"type":"string"},"text":{"type":"string"},"model":{"type":"string"}}}`)
	case cloudRoutineUpdate:
		return json.RawMessage(`{"type":"object","additionalProperties":false,"required":["trigger_id"],"properties":{` + id + `,` + name + `,` + schedule + `}}`)
	case cloudRoutineUpdatePrompt:
		return json.RawMessage(`{"type":"object","additionalProperties":false,"required":["trigger_id","text"],"properties":{` + id + `,"text":{"type":"string","description":"Replacement prompt for future scheduled runs"}}}`)
	case cloudRoutineSetEnabled:
		return json.RawMessage(`{"type":"object","additionalProperties":false,"required":["trigger_id","enabled"],"properties":{` + id + `,"enabled":{"type":"boolean"}}}`)
	default:
		return json.RawMessage(`{"type":"object","additionalProperties":false,"required":["trigger_id"],"properties":{` + id + `}}`)
	}
}

func writeCloudRoutine(ctx context.Context, client *http.Client, auth *coreauth.Auth, token string, op cloudOperation, args map[string]json.RawMessage, stillAuthorized func() bool) (json.RawMessage, error) {
	var id, environment string
	if op == cloudRoutineCreate {
		if json.Unmarshal(args["environment_id"], &environment) != nil || !validCloudResourceID(environment, "env_", "ccpool_") {
			return nil, fmt.Errorf("valid Claude cloud environment ID is required")
		}
	} else if json.Unmarshal(args["trigger_id"], &id) != nil || !validCloudResourceID(id, "trig_") {
		return nil, fmt.Errorf("valid Claude scheduled task ID is required")
	}
	fields, err := cloudRoutineWriteFields(op, args, environment)
	if err != nil {
		return nil, err
	}
	method, endpoint := http.MethodPost, cloudRoutinesURL
	if id != "" {
		endpoint += "/" + id
	}
	var body []byte
	if op == cloudRoutineDelete {
		method = http.MethodDelete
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
		current, err := fetchCloudJSON(ctx, client, op, http.MethodGet, endpoint, token, org, nil)
		if err != nil {
			return nil, err
		}
		routine := current.Get("trigger")
		if routine.Get("id").String() != id {
			return nil, fmt.Errorf("Claude scheduled task response did not match the requested ID")
		}
		switch {
		case op == cloudRoutineClearConnectors:
			if routine.Get("enabled").Type != ojson.False {
				return nil, fmt.Errorf("Claude scheduled task must be disabled before clearing connectors")
			}
			fields["clear_mcp_connections"] = true
		case op == cloudRoutineDelete, op == cloudRoutineSetEnabled && fields["enabled"] == false:
		case !routineHasNoConnectors(routine):
			return nil, fmt.Errorf("Claude scheduled task must have a verified empty connector list for this operation")
		}
		if op == cloudRoutineUpdatePrompt {
			prompt, _ := fields["text"].(string)
			job, err := patchCloudRoutinePrompt(routine.Get("job_config"), prompt)
			if err != nil {
				return nil, err
			}
			fields = map[string]any{"job_config": job}
		}
	} else {
		detail, err := fetchCloudJSON(ctx, client, cloudEnvironmentDetail, http.MethodGet, cloudEnvironmentsURL+"/"+environment, token, org, nil)
		if err != nil {
			return nil, err
		}
		if detail.Get("id").String() != environment {
			return nil, fmt.Errorf("Claude cloud response did not match the selected environment")
		}
	}
	if !stillAuthorized() {
		return nil, fmt.Errorf("Claude scheduled task access was revoked")
	}
	if op == cloudRoutineRun {
		endpoint += "/run"
	}
	if method == http.MethodPost {
		body, err = json.Marshal(fields)
		if err != nil {
			return nil, err
		}
	}
	doc, err := fetchCloudJSON(ctx, client, op, method, endpoint, token, org, body)
	if err != nil {
		return nil, err
	}
	if op == cloudRoutineDelete {
		return accountToolResult(map[string]any{"id": id, "deleted": true})
	}
	routine := doc.Get("trigger")
	replyID := routine.Get("id").String()
	if !validCloudResourceID(replyID, "trig_") || (id != "" && replyID != id) {
		return nil, fmt.Errorf("Claude cloud did not confirm the requested scheduled task")
	}
	if enabled, ok := fields["enabled"].(bool); ok && (!routine.Get("enabled").Exists() || routine.Get("enabled").Bool() != enabled) {
		return nil, fmt.Errorf("Claude cloud did not confirm the scheduled task state")
	}
	if (op == cloudRoutineCreate || op == cloudRoutineClearConnectors) && !routineHasNoConnectors(routine) {
		return nil, fmt.Errorf("Claude cloud did not confirm a connector-free scheduled task")
	}
	result := cloudRoutineFields(routine)
	if op == cloudRoutineRun {
		session := doc.Get("session_id").String()
		if !validCloudSessionID(session) {
			return nil, fmt.Errorf("Claude cloud did not return a scheduled run session ID")
		}
		result["session_id"] = session
	}
	return accountToolResult(result)
}

func routineHasNoConnectors(routine ojson.Result) bool {
	connections := routine.Get("mcp_connections")
	return connections.IsArray() && len(connections.Array()) == 0
}

func cloudRoutineWriteFields(op cloudOperation, args map[string]json.RawMessage, environment string) (map[string]any, error) {
	fields := make(map[string]any)
	var model string
	for key, raw := range args {
		switch key {
		case "trigger_id":
			if op != cloudRoutineCreate {
				continue
			}
		case "environment_id", "text", "model":
			if op == cloudRoutineUpdatePrompt && key == "text" {
				value, err := cloudText(raw)
				if err != nil {
					return nil, err
				}
				fields["text"] = value
				continue
			}
			if op == cloudRoutineCreate {
				if key == "model" && (json.Unmarshal(raw, &model) != nil || strings.TrimSpace(model) == "" || len(model) > 128) {
					return nil, fmt.Errorf("invalid Claude scheduled task model")
				}
				continue
			}
		case "name", "cron_expression", "run_once_at":
			if op == cloudRoutineCreate || op == cloudRoutineUpdate {
				var value string
				if json.Unmarshal(raw, &value) != nil || strings.TrimSpace(value) == "" || len(value) > 256 {
					return nil, fmt.Errorf("invalid Claude scheduled task %s", key)
				}
				switch key {
				case "cron_expression":
					parts := strings.Fields(value)
					if len(parts) == 6 && strings.HasPrefix(parts[0], "CRON_TZ=") && len(parts[0]) > len("CRON_TZ=") {
						parts = parts[1:]
					}
					if len(parts) != 5 || strings.Contains(parts[0], "=") {
						return nil, fmt.Errorf("Claude scheduled task cron requires five fields and an optional CRON_TZ prefix")
					}
				case "run_once_at":
					at, err := time.Parse(time.RFC3339, value)
					if err != nil || !at.After(time.Now()) {
						return nil, fmt.Errorf("Claude scheduled task requires a future RFC3339 timestamp")
					}
					value = at.UTC().Format(time.RFC3339)
				}
				fields[key] = value
				continue
			}
		case "enabled":
			if op == cloudRoutineSetEnabled {
				var enabled *bool
				if json.Unmarshal(raw, &enabled) != nil || enabled == nil {
					return nil, fmt.Errorf("Claude scheduled task enabled must be a boolean")
				}
				fields[key] = *enabled
				continue
			}
		}
		return nil, fmt.Errorf("unsupported Claude scheduled task argument %q", key)
	}
	_, cron := fields["cron_expression"]
	_, once := fields["run_once_at"]
	if (cron && once) || (op == cloudRoutineCreate && !cron && !once) {
		return nil, fmt.Errorf("choose one Claude scheduled task schedule")
	}
	if (op == cloudRoutineUpdate || op == cloudRoutineSetEnabled || op == cloudRoutineUpdatePrompt) && len(fields) == 0 {
		return nil, fmt.Errorf("Claude scheduled task update requires a change")
	}
	if op != cloudRoutineCreate {
		return fields, nil
	}
	if fields["name"] == nil {
		return nil, fmt.Errorf("Claude scheduled task name is required")
	}
	prompt, err := cloudText(args["text"])
	if err != nil {
		return nil, err
	}
	session := map[string]any{"sources": []any{}, "allowed_tools": []string{}}
	if model != "" {
		session["model"] = model
	}
	fields["enabled"] = false
	fields["clear_mcp_connections"] = true
	fields["job_config"] = map[string]any{"ccr": map[string]any{
		"environment_id": environment, "session_context": session,
		"events": []map[string]any{{"data": map[string]any{
			"uuid": uuid.NewString(), "session_id": "", "type": "user", "parent_tool_use_id": nil,
			"message": map[string]string{"role": "user", "content": prompt},
		}}},
	}}
	return fields, nil
}

func patchCloudRoutinePrompt(job ojson.Result, prompt string) (json.RawMessage, error) {
	index := -1
	for i, event := range job.Get("ccr.events").Array() {
		data := event.Get("data")
		if data.Get("type").String() == "user" && data.Get("message.role").String() == "user" {
			if index != -1 {
				return nil, fmt.Errorf("Claude scheduled task has multiple saved user messages")
			}
			index = i
		}
	}
	if index == -1 {
		return nil, fmt.Errorf("Claude scheduled task did not expose a saved user prompt")
	}
	doc := ojson.NewDocString(job.Raw)
	path := "ccr.events." + strconv.Itoa(index) + ".data."
	if err := doc.Set(path+"message.content", prompt); err != nil {
		return nil, fmt.Errorf("could not update Claude scheduled task prompt")
	}
	if err := doc.Set(path+"uuid", uuid.NewString()); err != nil {
		return nil, fmt.Errorf("could not update Claude scheduled task event ID")
	}
	return json.RawMessage(doc.Bytes()), nil
}
