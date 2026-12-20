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

func launchCloudSession(ctx context.Context, client *http.Client, auth *coreauth.Auth, token string, operation cloudOperation, args map[string]json.RawMessage, stillAuthorized func() bool) (json.RawMessage, error) {
	environment, body, sessionConfig, err := buildCloudLaunch(operation, args)
	if err != nil {
		return nil, err
	}
	var bundle []byte
	if operation == cloudSessionCreateFromBundle {
		bundle, err = decodeCloudBundle(args["bundle_base64"])
		if err != nil {
			return nil, err
		}
	}
	profile, err := verifySubscriptionProfile(ctx, client, auth, token)
	if err != nil {
		return nil, err
	}
	if !stillAuthorized() {
		return nil, fmt.Errorf("Claude cloud access was revoked")
	}
	if operation == cloudSessionCreateFromBundle {
		id, errUpload := stageCloudBundle(ctx, client, token, profile, environment, bundle, stillAuthorized)
		if errUpload != nil {
			return nil, errUpload
		}
		sessionConfig["seed_bundle_file_id"] = id
		body["config"] = sessionConfig
	} else {
		body["session_context"] = sessionConfig
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	if !stillAuthorized() {
		return nil, fmt.Errorf("Claude cloud access was revoked")
	}
	result, err := fetchCloudJSON(ctx, client, operation, http.MethodPost, cloudSessionsURL, token, profile.Organization.UUID, payload)
	if err != nil {
		return nil, err
	}
	session := result.Get("session")
	if !validCloudSessionID(session.Get("id").String()) {
		return nil, fmt.Errorf("Claude cloud did not return a valid new session ID")
	}
	return accountToolResult(cloudSessionFields(session))
}

func buildCloudLaunch(operation cloudOperation, args map[string]json.RawMessage) (string, map[string]any, map[string]any, error) {
	for field := range args {
		if operation == cloudSessionCreateFromBundle && field == "bundle_base64" {
			continue
		}
		switch field {
		case "environment_id", "title", "text", "model":
		default:
			return "", nil, nil, fmt.Errorf("unsupported Claude cloud launch argument %q", field)
		}
	}
	var environment string
	if json.Unmarshal(args["environment_id"], &environment) != nil || !validCloudResourceID(environment, "env_", "ccpool_") ||
		(operation == cloudSessionCreateFromBundle && !validCloudResourceID(environment, "env_")) {
		return "", nil, nil, fmt.Errorf("valid Claude cloud environment ID is required")
	}
	title, err := cloudSessionTitle(args["title"])
	if err != nil {
		return "", nil, nil, err
	}
	text, err := cloudText(args["text"])
	if err != nil {
		return "", nil, nil, err
	}
	sessionContext := map[string]any{"sources": []any{}, "outcomes": []any{}}
	if raw, ok := args["model"]; ok {
		var model string
		if json.Unmarshal(raw, &model) != nil || strings.TrimSpace(model) == "" || len(model) > 128 {
			return "", nil, nil, fmt.Errorf("invalid Claude cloud launch model")
		}
		sessionContext["model"] = model
	}
	return environment, map[string]any{
		"title": title, "environment_id": environment,
		"events": []map[string]any{cloudUserEvent(uuid.NewString(), text)},
	}, sessionContext, nil
}
