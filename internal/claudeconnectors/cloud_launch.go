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

func launchCloudSession(ctx context.Context, client *http.Client, auth *coreauth.Auth, token string, args map[string]json.RawMessage, stillAuthorized func() bool) (json.RawMessage, error) {
	body, err := buildCloudLaunch(args)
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
	result, err := fetchCloudJSON(ctx, client, cloudSessionCreate, http.MethodPost, cloudSessionsURL, token, profile.Organization.UUID, body)
	if err != nil {
		return nil, err
	}
	session := result.Get("session")
	if !validCloudSessionID(session.Get("id").String()) {
		return nil, fmt.Errorf("Claude cloud did not return a valid new session ID")
	}
	return accountToolResult(cloudSessionFields(session))
}

func buildCloudLaunch(args map[string]json.RawMessage) ([]byte, error) {
	for field := range args {
		switch field {
		case "environment_id", "title", "text", "model":
		default:
			return nil, fmt.Errorf("unsupported Claude cloud launch argument %q", field)
		}
	}
	var environment, title string
	if json.Unmarshal(args["environment_id"], &environment) != nil || !validCloudResourceID(environment, "env_", "ccpool_") {
		return nil, fmt.Errorf("valid Claude cloud environment ID is required")
	}
	if json.Unmarshal(args["title"], &title) != nil || strings.TrimSpace(title) == "" || len(title) > 256 {
		return nil, fmt.Errorf("Claude cloud session title must contain 1 to 256 bytes")
	}
	text, err := cloudText(args["text"])
	if err != nil {
		return nil, err
	}
	sessionContext := map[string]any{"sources": []any{}, "outcomes": []any{}}
	if raw, ok := args["model"]; ok {
		var model string
		if json.Unmarshal(raw, &model) != nil || strings.TrimSpace(model) == "" || len(model) > 128 {
			return nil, fmt.Errorf("invalid Claude cloud launch model")
		}
		sessionContext["model"] = model
	}
	return json.Marshal(map[string]any{
		"title": title, "environment_id": environment, "session_context": sessionContext,
		"events": []map[string]any{cloudUserEvent(uuid.NewString(), text)},
	})
}
