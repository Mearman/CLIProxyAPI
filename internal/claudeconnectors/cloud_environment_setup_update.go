package claudeconnectors

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"strings"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

var cloudEnvironmentUpdateSetupSchema = json.RawMessage(`{
	"type":"object","additionalProperties":false,"required":["environment_id"],
	"properties":{
		"environment_id":{"type":"string"},
		"setup_script":{"type":["string","null"],"description":"Replace the startup script or clear it with null"},
		"environment_variables":{"type":"object","additionalProperties":{"type":["string","null"]},"description":"Set named variables or remove individual variables with null"}
	}
}`)

// Both environment APIs can mutate the same resource. Serialize writes in this
// process by provider ID so two clients cannot overwrite each other's edits.
var cloudEnvironmentLocks = func() [64]chan struct{} {
	var locks [64]chan struct{}
	for i := range locks {
		locks[i] = make(chan struct{}, 1)
	}
	return locks
}()

func lockCloudEnvironment(ctx context.Context, id string) (func(), error) {
	key := sha256.Sum256([]byte(id))
	lock := cloudEnvironmentLocks[int(key[0])%len(cloudEnvironmentLocks)]
	select {
	case lock <- struct{}{}:
		return func() { <-lock }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func updateCloudEnvironmentSetup(ctx context.Context, client *http.Client, auth *coreauth.Auth, token string, args map[string]json.RawMessage, stillAuthorized func() bool) (json.RawMessage, error) {
	var id string
	if json.Unmarshal(args["environment_id"], &id) != nil || !validCloudResourceID(id, "env_") {
		return nil, fmt.Errorf("valid Claude Code environment ID is required")
	}
	script := args["setup_script"]
	var variables map[string]*string
	for key, raw := range args {
		switch key {
		case "environment_id":
		case "setup_script":
			var value *string
			if json.Unmarshal(raw, &value) != nil || (value != nil && strings.ContainsRune(*value, 0)) {
				return nil, fmt.Errorf("invalid Claude Code setup script")
			}
		case "environment_variables":
			if json.Unmarshal(raw, &variables) != nil || variables == nil {
				return nil, fmt.Errorf("Claude Code environment changes must be an object of strings or nulls")
			}
			for name, value := range variables {
				if !validCloudEnvironmentVariable(name) || (value != nil && strings.ContainsRune(*value, 0)) {
					return nil, fmt.Errorf("invalid Claude Code environment variable name or value")
				}
			}
		default:
			return nil, fmt.Errorf("unsupported Claude Code startup setting %q", key)
		}
	}
	if script == nil && len(variables) == 0 {
		return nil, fmt.Errorf("at least one startup setting must change")
	}
	profile, err := verifySubscriptionProfile(ctx, client, auth, token)
	if err != nil {
		return nil, err
	}
	if !stillAuthorized() {
		return nil, fmt.Errorf("Claude cloud access was revoked")
	}
	org, subject := profile.Organization.UUID, profile.Account.UUID
	detail, err := fetchCloudJSON(ctx, client, cloudEnvironmentDetail, http.MethodGet, cloudEnvironmentsURL+"/"+id, token, org, nil)
	if err != nil {
		return nil, err
	}
	if detail.Get("id").String() != id || detail.Get("scope").String() != "account" || !cloudEnvironmentOwnerMatches(detail, subject) {
		return nil, fmt.Errorf("Claude Code startup settings require an account-private environment")
	}
	if !stillAuthorized() {
		return nil, fmt.Errorf("Claude cloud access was revoked")
	}
	endpoint := cloudEnvironmentProvidersURL + "/" + id
	current, err := fetchCloudJSON(ctx, client, cloudEnvironmentUpdateSetup, http.MethodGet, endpoint, token, org, nil)
	if err != nil {
		return nil, err
	}
	if current.Get("environment_id").String() != id || !cloudEnvironmentOwnerMatches(current, subject) {
		return nil, fmt.Errorf("Claude cloud response did not match the selected environment and owner")
	}
	doc, err := patchCloudEnvironmentSetup(current, script, variables)
	if err != nil {
		return nil, err
	}
	if !stillAuthorized() {
		return nil, fmt.Errorf("Claude cloud access was revoked")
	}
	updated, err := fetchCloudJSON(ctx, client, cloudEnvironmentUpdateSetup, http.MethodPost, endpoint, token, org, doc.Bytes())
	if err != nil {
		return nil, err
	}
	if updated.Get("environment_id").String() != id || !cloudEnvironmentOwnerMatches(updated, subject) {
		return nil, fmt.Errorf("Claude cloud did not confirm the requested environment update")
	}
	receipt := cloudScalarFields(updated, "name", "description", "state")
	receipt["id"] = id
	receipt["scope"] = "account"
	return accountToolResult(receipt)
}

func patchCloudEnvironmentSetup(current ojson.Result, script json.RawMessage, variables map[string]*string) (*ojson.Doc, error) {
	name, description, cfg := current.Get("name"), current.Get("description"), current.Get("config")
	if name.Type != ojson.String || name.String() == "" ||
		(description.Exists() && description.Type != ojson.String && description.Type != ojson.Null) ||
		cfg.Get("environment_type").String() != "anthropic" || cfg.Get("cwd").Type != ojson.String {
		return nil, fmt.Errorf("Claude cloud returned an incomplete startup configuration")
	}
	// The legacy update requires a string even when the provider stores no description.
	if description.Type != ojson.String {
		description = ojson.Parse(`""`)
	}
	doc := ojson.NewDocString(`{}`)
	for key, field := range map[string]ojson.Result{"name": name, "description": description, "config": cfg} {
		if err := doc.SetRaw(key, field.Raw); err != nil {
			return nil, fmt.Errorf("could not preserve Claude Code environment configuration")
		}
	}
	if script != nil {
		if err := doc.SetRawBytes("config.init_script", script); err != nil {
			return nil, fmt.Errorf("could not set Claude Code setup script")
		}
	}
	if len(variables) > 0 {
		existing := make(map[string]json.RawMessage)
		if values := cfg.Get("environment"); values.Exists() && values.Type != ojson.Null {
			if !values.IsObject() || json.Unmarshal([]byte(values.Raw), &existing) != nil {
				return nil, fmt.Errorf("Claude cloud returned invalid environment variables")
			}
		}
		for key, value := range variables {
			if value == nil {
				delete(existing, key)
				continue
			}
			raw, err := json.Marshal(*value)
			if err != nil {
				return nil, fmt.Errorf("could not set Claude Code environment variable")
			}
			existing[key] = raw
		}
		if err := doc.Set("config.environment", existing); err != nil {
			return nil, fmt.Errorf("could not preserve Claude Code environment variables")
		}
	}
	return doc, nil
}
