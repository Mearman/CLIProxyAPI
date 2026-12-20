package claudeconnectors

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/MoeForge/moego/json"
	"github.com/google/uuid"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

type cloudLaunch struct {
	environment  string
	body, config map[string]any
}

func launchCloudSession(ctx context.Context, client *http.Client, auth *coreauth.Auth, token string, operation cloudOperation, args map[string]json.RawMessage, stillAuthorized func() bool) (json.RawMessage, error) {
	var bundle io.Reader
	var size int64
	if operation == cloudSessionCreateFromBundle {
		data, err := decodeCloudBundle(args["bundle_base64"])
		if err != nil {
			return nil, err
		}
		bundle, size = bytes.NewReader(data), int64(len(data))
	}
	launch, err := buildCloudLaunch(operation, args)
	if err != nil {
		return nil, err
	}
	return sendCloudLaunch(ctx, client, auth, token, operation, launch, bundle, size, stillAuthorized)
}

func sendCloudLaunch(ctx context.Context, client *http.Client, auth *coreauth.Auth, token string, operation cloudOperation, launch cloudLaunch, bundle io.Reader, size int64, stillAuthorized func() bool) (json.RawMessage, error) {
	profile, err := verifySubscriptionProfile(ctx, client, auth, token)
	if err != nil {
		return nil, err
	}
	if !stillAuthorized() {
		return nil, fmt.Errorf("Claude cloud access was revoked")
	}
	switch operation {
	case cloudSessionCreateFromBundle:
		id, errUpload := stageCloudBundle(ctx, client, token, profile, launch.environment, bundle, size, stillAuthorized)
		if errUpload != nil {
			return nil, errUpload
		}
		launch.config["seed_bundle_file_id"] = id
		launch.body["config"] = launch.config
	case cloudSessionCreateFromRepository:
		// The provider ignores sources inside session_context and checks the repository out only from config.
		launch.body["config"] = launch.config
	default:
		launch.body["session_context"] = launch.config
	}
	payload, err := json.Marshal(launch.body)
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

func buildCloudLaunch(operation cloudOperation, args map[string]json.RawMessage) (cloudLaunch, error) {
	for field := range args {
		if operation == cloudSessionCreateFromBundle && field == "bundle_base64" {
			continue
		}
		if operation == cloudSessionCreateFromRepository && (field == "repository" || field == "revision") {
			continue
		}
		switch field {
		case "environment_id", "title", "text", "model":
		default:
			return cloudLaunch{}, fmt.Errorf("unsupported Claude cloud launch argument %q", field)
		}
	}
	var environment string
	if json.Unmarshal(args["environment_id"], &environment) != nil || !validCloudResourceID(environment, "env_", "ccpool_") ||
		(operation == cloudSessionCreateFromBundle && !validCloudResourceID(environment, "env_")) {
		return cloudLaunch{}, fmt.Errorf("valid Claude cloud environment ID is required")
	}
	title, err := cloudSessionTitle(args["title"])
	if err != nil {
		return cloudLaunch{}, err
	}
	text, err := cloudText(args["text"])
	if err != nil {
		return cloudLaunch{}, err
	}
	sessionContext := map[string]any{"sources": []any{}, "outcomes": []any{}}
	if operation == cloudSessionCreateFromRepository {
		source, errSource := cloudRepositorySource(args)
		if errSource != nil {
			return cloudLaunch{}, errSource
		}
		sessionContext["sources"] = []any{source}
	}
	if raw, ok := args["model"]; ok {
		var model string
		if json.Unmarshal(raw, &model) != nil || strings.TrimSpace(model) == "" || len(model) > 128 {
			return cloudLaunch{}, fmt.Errorf("invalid Claude cloud launch model")
		}
		sessionContext["model"] = model
	}
	return cloudLaunch{environment: environment, config: sessionContext, body: map[string]any{
		"title": title, "environment_id": environment,
		"events": []map[string]any{cloudUserEvent(uuid.NewString(), text)},
	}}, nil
}
