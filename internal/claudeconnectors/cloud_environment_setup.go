package claudeconnectors

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

const cloudEnvironmentProvidersURL = "https://api.anthropic.com/v1/environment_providers"
const cloudEnvironmentSetupURL = cloudEnvironmentProvidersURL + "/cloud/create"

var cloudEnvironmentSetupSchema = json.RawMessage(`{
	"type":"object","additionalProperties":false,"required":["name"],
	"properties":{
		"name":{"type":"string","minLength":1,"maxLength":256},
		"description":{"type":"string","maxLength":1024},
		"setup_script":{"type":"string","description":"Bash script executed when Anthropic provisions the environment"},
		"environment_variables":{"type":"object","additionalProperties":{"type":"string"},"description":"Worker-readable environment variables"},
		"allowed_hosts":{"type":"array","items":{"type":"string"}},
		"allow_default_hosts":{"type":"boolean","description":"Allow Anthropic's default outbound hosts in addition to allowed_hosts"}
	}
}`)

func createCloudEnvironmentWithSetup(ctx context.Context, client *http.Client, auth *coreauth.Auth, token string, args map[string]json.RawMessage, stillAuthorized func() bool) (json.RawMessage, error) {
	body, err := encodeCloudEnvironmentSetup(args)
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
	created, err := fetchCloudJSON(ctx, client, cloudEnvironmentCreateWithSetup, http.MethodPost, cloudEnvironmentSetupURL, token, profile.Organization.UUID, body)
	if err != nil {
		return nil, err
	}
	id := created.Get("environment_id").String()
	if !validCloudResourceID(id, "env_") {
		return nil, fmt.Errorf("Claude cloud did not return a valid new environment ID")
	}
	if !cloudEnvironmentOwnerMatches(created, profile.Account.UUID) {
		return nil, fmt.Errorf("Claude cloud returned an environment owned by a different account")
	}
	if !stillAuthorized() {
		return nil, fmt.Errorf("Claude cloud access was revoked")
	}
	detail, err := fetchCloudJSON(ctx, client, cloudEnvironmentDetail, http.MethodGet, cloudEnvironmentsURL+"/"+id, token, profile.Organization.UUID, nil)
	if err != nil {
		return nil, err
	}
	if detail.Get("id").String() != id || detail.Get("scope").String() != "account" {
		return nil, fmt.Errorf("Claude cloud did not confirm the new environment is account-private")
	}
	return accountToolResult(cloudEnvironmentSettings(detail))
}

func cloudEnvironmentOwnerMatches(environment ojson.Result, subject string) bool {
	owner := environment.Get("owner_account_uuid")
	return !owner.Exists() || owner.Type == ojson.Null || (owner.Type == ojson.String && owner.String() == subject)
}

func encodeCloudEnvironmentSetup(args map[string]json.RawMessage) ([]byte, error) {
	var name string
	if json.Unmarshal(args["name"], &name) != nil || strings.TrimSpace(name) == "" || len(name) > 256 {
		return nil, fmt.Errorf("Claude Code environment name must contain 1 to 256 bytes")
	}
	fields := map[string]any{"name": name, "kind": "anthropic_cloud", "description": ""}
	settings := map[string]any{
		"environment_type": "anthropic",
		"cwd":              "/home/user",
		"init_script":      nil,
		"environment":      map[string]string{},
		"languages":        []any{},
	}
	network := map[string]any{"allowed_hosts": []string{}, "allow_default_hosts": false}
	for key, raw := range args {
		switch key {
		case "name":
		case "description", "setup_script":
			var value *string
			if json.Unmarshal(raw, &value) != nil || value == nil || strings.ContainsRune(*value, 0) {
				return nil, fmt.Errorf("invalid Claude Code environment %s", key)
			}
			if key == "description" {
				if len(*value) > 1024 {
					return nil, fmt.Errorf("Claude Code environment description exceeds 1024 bytes")
				}
				fields[key] = *value
			} else {
				settings["init_script"] = *value
			}
		case "environment_variables":
			var variables map[string]*string
			if json.Unmarshal(raw, &variables) != nil || variables == nil {
				return nil, fmt.Errorf("Claude Code environment variables must be an object of strings")
			}
			for name, value := range variables {
				if !validCloudEnvironmentVariable(name) || value == nil || strings.ContainsRune(*value, 0) {
					return nil, fmt.Errorf("invalid Claude Code environment variable name or value")
				}
			}
			settings["environment"] = variables
		case "allowed_hosts":
			var hosts []*string
			if json.Unmarshal(raw, &hosts) != nil || hosts == nil {
				return nil, fmt.Errorf("Claude Code allowed hosts must be an array of strings")
			}
			for _, host := range hosts {
				if host == nil || strings.TrimSpace(*host) == "" {
					return nil, fmt.Errorf("invalid Claude Code environment host")
				}
			}
			network[key] = hosts
		case "allow_default_hosts":
			var enabled *bool
			if json.Unmarshal(raw, &enabled) != nil || enabled == nil {
				return nil, fmt.Errorf("invalid Claude Code default hosts setting")
			}
			network[key] = *enabled
		default:
			return nil, fmt.Errorf("unsupported Claude Code environment argument %q", key)
		}
	}
	settings["network_config"] = network
	fields["config"] = settings
	return json.Marshal(fields)
}

func validCloudEnvironmentVariable(name string) bool {
	const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_"
	return name != "" && strings.ContainsRune(letters, rune(name[0])) && strings.Trim(name[1:], letters+"0123456789") == ""
}
