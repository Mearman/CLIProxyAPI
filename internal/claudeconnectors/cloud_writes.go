package claudeconnectors

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/MoeForge/moego/json"
	"github.com/google/uuid"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func accountToolAnnotations(operation cloudOperation) json.RawMessage {
	switch operation {
	case cloudSessionMessage, cloudSessionCreate, cloudSessionCreateFromBundle, cloudSessionCreateFromRepository, cloudUltrareviewLaunch, cloudUltrareviewPost, cloudPullRequestSubscribe, cloudPullRequestUnsubscribe, cloudEnvironmentCreate, cloudEnvironmentCreateShared, cloudEnvironmentCreateWithSetup, cloudRoutineCreate, cloudRoutineRun:
		return json.RawMessage(`{"readOnlyHint":false,"destructiveHint":false,"openWorldHint":true}`)
	case cloudSessionArchive, cloudSessionRename, cloudSessionRestore, cloudSessionDelete,
		cloudEnvironmentUpdate, cloudEnvironmentArchive, cloudEnvironmentDelete, cloudEnvironmentUpdateSetup,
		cloudEnvironmentUpdateShared, cloudEnvironmentArchiveShared, cloudEnvironmentDeleteShared,
		cloudRoutineUpdate, cloudRoutineSetEnabled, cloudRoutineDelete, cloudRoutineUpdatePrompt, cloudRoutineClearConnectors:
		return json.RawMessage(`{"readOnlyHint":false,"destructiveHint":true,"openWorldHint":true}`)
	default:
		return json.RawMessage(`{"readOnlyHint":true,"destructiveHint":false}`)
	}
}

func writeCloudSession(ctx context.Context, client *http.Client, auth *coreauth.Auth, token string, operation cloudOperation, args map[string]json.RawMessage, stillAuthorized func() bool) (json.RawMessage, error) {
	var id string
	if json.Unmarshal(args["session_id"], &id) != nil || !validCloudSessionID(id) {
		return nil, fmt.Errorf("invalid Claude cloud session ID")
	}
	method, endpoint := http.MethodPost, cloudSessionsURL+"/"+id
	body := []byte(`{}`)
	var messageID, title string
	var err error
	switch operation {
	case cloudSessionMessage:
		messageID, body, err = buildCloudMessage(id, args)
		if err != nil {
			return nil, err
		}
		endpoint += "/events"
	case cloudSessionRename:
		if len(args) != 2 {
			return nil, fmt.Errorf("Claude cloud rename accepts only the session ID and title")
		}
		title, err = cloudSessionTitle(args["title"])
		if err != nil {
			return nil, err
		}
		method = http.MethodPut
		body, err = json.Marshal(map[string]string{"title": title})
		if err != nil {
			return nil, err
		}
	default:
		if len(args) != 1 {
			return nil, fmt.Errorf("Claude cloud session operation accepts only a session ID")
		}
		switch operation {
		case cloudSessionArchive:
			endpoint += "/archive"
		case cloudSessionRestore:
			endpoint += "/unarchive"
		case cloudSessionDelete:
			method, body = http.MethodDelete, nil
		}
	}
	profile, err := verifySubscriptionProfile(ctx, client, auth, token)
	if err != nil {
		return nil, err
	}
	if !stillAuthorized() {
		return nil, fmt.Errorf("Claude cloud access was revoked")
	}
	result, err := fetchCloudJSON(ctx, client, operation, method, endpoint, token, profile.Organization.UUID, body)
	if err != nil {
		return nil, err
	}
	switch operation {
	case cloudSessionArchive:
		return accountToolResult(map[string]any{"session_id": id, "archived": true})
	case cloudSessionDelete:
		return accountToolResult(map[string]any{"session_id": id, "deleted": true})
	case cloudSessionRename, cloudSessionRestore:
		session := result.Get("session")
		if session.Get("id").String() != id ||
			(operation == cloudSessionRename && session.Get("title").String() != title) {
			return nil, fmt.Errorf("Claude cloud response did not confirm the requested session change")
		}
		return accountToolResult(cloudSessionFields(session))
	}
	resultEvent := result.Get("results.0")
	eventID := resultEvent.Get("event_id").String()
	if eventID == "" {
		return nil, fmt.Errorf("Claude cloud did not acknowledge the queued message")
	}
	return accountToolResult(map[string]any{
		"session_id": id, "message_id": messageID, "event_id": eventID, "queued": true,
		"sequence_num": resultEvent.Get("sequence_num").String(), "duplicate": resultEvent.Get("duplicate").Bool(),
	})
}

func cloudSessionTitle(raw json.RawMessage) (string, error) {
	var title string
	if json.Unmarshal(raw, &title) != nil || strings.TrimSpace(title) == "" || len(title) > 256 {
		return "", fmt.Errorf("Claude cloud session title must contain 1 to 256 bytes")
	}
	return title, nil
}

func buildCloudMessage(sessionID string, args map[string]json.RawMessage) (string, []byte, error) {
	for field := range args {
		if field != "session_id" && field != "text" && field != "message_id" {
			return "", nil, fmt.Errorf("unsupported Claude cloud message argument %q", field)
		}
	}
	userText, err := cloudText(args["text"])
	if err != nil {
		return "", nil, err
	}
	messageID := uuid.NewString()
	if raw, ok := args["message_id"]; ok {
		var id string
		if json.Unmarshal(raw, &id) != nil {
			return "", nil, fmt.Errorf("invalid Claude cloud message UUID")
		}
		parsed, err := uuid.Parse(id)
		if err != nil || parsed == uuid.Nil || parsed.String() != strings.ToLower(id) {
			return "", nil, fmt.Errorf("invalid Claude cloud message UUID")
		}
		messageID = parsed.String()
	}
	body, err := json.Marshal(map[string]any{"session_id": sessionID, "events": []map[string]any{cloudUserEvent(messageID, userText)}})
	return messageID, body, err
}

func cloudText(raw json.RawMessage) (string, error) {
	var value string
	if json.Unmarshal(raw, &value) != nil || strings.TrimSpace(value) == "" || len(value) > 256<<10 {
		return "", fmt.Errorf("Claude cloud messages require nonempty text up to 256 KiB")
	}
	return value, nil
}

func cloudUserEvent(messageID, text string) map[string]any {
	return map[string]any{"payload": map[string]any{
		"type": "user",
		"uuid": messageID,
		"message": map[string]any{
			"role": "user", "content": []map[string]string{{"type": "text", "text": text}},
		},
	}}
}
