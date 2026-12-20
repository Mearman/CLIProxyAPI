package claudeconnectors

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

const environmentSettingsSchema = `
	"name":{"type":"string","minLength":1,"maxLength":256},
	"description":{"type":"string","maxLength":1024},
	"networking":{"type":"object","additionalProperties":false,"required":["type"],"properties":{
		"type":{"enum":["limited","unrestricted"]},
		"allowed_hosts":{"type":"array","items":{"type":"string"}},
		"allow_package_managers":{"type":"boolean"},
		"allow_mcp_servers":{"type":"boolean"}
	}},
	"packages":{"type":"object","additionalProperties":false,"properties":{
		"apt":{"type":"array","items":{"type":"string"}},
		"cargo":{"type":"array","items":{"type":"string"}},
		"gem":{"type":"array","items":{"type":"string"}},
		"go":{"type":"array","items":{"type":"string"}},
		"npm":{"type":"array","items":{"type":"string"}},
		"pip":{"type":"array","items":{"type":"string"}}
	}}`

func (operation cloudOperation) isEnvironmentManagement() bool {
	base, _ := operation.environmentBase()
	return base >= cloudEnvironmentDetail && base <= cloudEnvironmentDelete
}

// environmentBase maps an organisation-shared operation to the private operation it shares code with and reports whether the operation acts on shared environments.
func (operation cloudOperation) environmentBase() (cloudOperation, bool) {
	switch operation {
	case cloudEnvironmentCreateShared:
		return cloudEnvironmentCreate, true
	case cloudEnvironmentUpdateShared:
		return cloudEnvironmentUpdate, true
	case cloudEnvironmentArchiveShared:
		return cloudEnvironmentArchive, true
	case cloudEnvironmentDeleteShared:
		return cloudEnvironmentDelete, true
	}
	return operation, false
}

func (operation cloudOperation) environmentSchema() json.RawMessage {
	switch operation {
	case cloudEnvironmentCreate:
		return json.RawMessage(`{"type":"object","additionalProperties":false,"required":["name"],"properties":{` + environmentSettingsSchema + `}}`)
	case cloudEnvironmentUpdate:
		return json.RawMessage(`{"type":"object","additionalProperties":false,"required":["environment_id"],"properties":{"environment_id":{"type":"string"},` + environmentSettingsSchema + `}}`)
	default:
		return json.RawMessage(`{"type":"object","additionalProperties":false,"required":["environment_id"],"properties":{"environment_id":{"type":"string"}}}`)
	}
}

type cloudEnvironmentNetworking struct {
	Type                 string    `json:"type"`
	AllowedHosts         *[]string `json:"allowed_hosts,omitempty"`
	AllowPackageManagers *bool     `json:"allow_package_managers,omitempty"`
	AllowMCPServers      *bool     `json:"allow_mcp_servers,omitempty"`
}

type cloudEnvironmentPackages struct {
	Apt   *[]string `json:"apt,omitempty"`
	Cargo *[]string `json:"cargo,omitempty"`
	Gem   *[]string `json:"gem,omitempty"`
	Go    *[]string `json:"go,omitempty"`
	NPM   *[]string `json:"npm,omitempty"`
	Pip   *[]string `json:"pip,omitempty"`
}

func invokeCloudEnvironment(ctx context.Context, client *http.Client, auth *coreauth.Auth, token string, requested cloudOperation, args map[string]json.RawMessage, stillAuthorized func() bool) (json.RawMessage, error) {
	operation, shared := requested.environmentBase()
	method, endpoint := http.MethodPost, cloudEnvironmentsURL
	var id string
	if operation != cloudEnvironmentCreate {
		if json.Unmarshal(args["environment_id"], &id) != nil || !validCloudResourceID(id, "env_", "ccpool_") {
			return nil, fmt.Errorf("valid Claude cloud environment ID is required")
		}
		endpoint += "/" + id
	}
	var body []byte
	switch operation {
	case cloudEnvironmentCreate, cloudEnvironmentUpdate:
		var err error
		body, err = encodeCloudEnvironmentSettings(operation, shared, args)
		if err != nil {
			return nil, err
		}
	default:
		if len(args) != 1 {
			return nil, fmt.Errorf("Claude cloud environment operation accepts only environment_id")
		}
		switch operation {
		case cloudEnvironmentDetail:
			method = http.MethodGet
		case cloudEnvironmentArchive:
			endpoint += "/archive"
		case cloudEnvironmentDelete:
			method = http.MethodDelete
		}
	}
	profile, err := verifySubscriptionProfile(ctx, client, auth, token)
	if err != nil {
		return nil, err
	}
	if !stillAuthorized() {
		return nil, fmt.Errorf("Claude cloud access was revoked")
	}
	if id != "" && operation != cloudEnvironmentDetail {
		// A grant for private environments never reaches shared ones, and the reverse.
		current, errScope := fetchCloudJSON(ctx, client, cloudEnvironmentDetail, http.MethodGet, cloudEnvironmentsURL+"/"+id, token, profile.Organization.UUID, nil)
		if errScope != nil {
			return nil, errScope
		}
		if want := cloudEnvironmentScope(shared); current.Get("scope").String() != want {
			return nil, fmt.Errorf("this Claude cloud environment operation applies only to %s environments", want)
		}
		if !stillAuthorized() {
			return nil, fmt.Errorf("Claude cloud access was revoked")
		}
	}
	doc, err := fetchCloudJSON(ctx, client, operation, method, endpoint, token, profile.Organization.UUID, body)
	if err != nil {
		return nil, err
	}
	if operation == cloudEnvironmentDelete {
		if doc.Get("type").String() != "environment_deleted" ||
			doc.Get("environment_id").String() != id {
			return nil, fmt.Errorf("Claude cloud did not confirm deletion of the requested environment")
		}
		return accountToolResult(map[string]string{"id": id, "type": "environment_deleted"})
	}
	replyID := doc.Get("id").String()
	if !validCloudResourceID(replyID, "env_", "ccpool_") || (id != "" && replyID != id) {
		return nil, fmt.Errorf("Claude cloud response did not match the requested environment")
	}
	return accountToolResult(cloudEnvironmentSettings(doc))
}

// cloudEnvironmentScope names the provider scope that a private or shared grant may act on.
func cloudEnvironmentScope(shared bool) string {
	if shared {
		return "organization"
	}
	return "account"
}

func encodeCloudEnvironmentSettings(operation cloudOperation, shared bool, args map[string]json.RawMessage) ([]byte, error) {
	fields := make(map[string]any)
	settings := make(map[string]any)
	for name, raw := range args {
		switch name {
		case "environment_id":
			if operation == cloudEnvironmentCreate {
				return nil, fmt.Errorf("new Claude cloud environments do not accept an ID")
			}
		case "name", "description":
			var value *string
			limit := 1024
			if name == "name" {
				limit = 256
			}
			if json.Unmarshal(raw, &value) != nil || value == nil || len(*value) > limit ||
				(name == "name" && strings.TrimSpace(*value) == "") {
				return nil, fmt.Errorf("invalid Claude cloud environment %s", name)
			}
			fields[name] = *value
		case "networking":
			var network *cloudEnvironmentNetworking
			decoder := json.NewDecoder(bytes.NewReader(raw))
			decoder.DisallowUnknownFields()
			if decoder.Decode(&network) != nil || network == nil || (network.Type != "limited" && network.Type != "unrestricted") {
				return nil, fmt.Errorf("invalid Claude cloud environment networking settings")
			}
			settings["networking"] = network
		case "packages":
			var packages *cloudEnvironmentPackages
			decoder := json.NewDecoder(bytes.NewReader(raw))
			decoder.DisallowUnknownFields()
			if decoder.Decode(&packages) != nil || packages == nil {
				return nil, fmt.Errorf("invalid Claude cloud environment packages")
			}
			settings["packages"] = packages
		default:
			return nil, fmt.Errorf("unsupported Claude cloud environment argument %q", name)
		}
	}
	if operation == cloudEnvironmentCreate {
		if _, ok := fields["name"]; !ok {
			return nil, fmt.Errorf("Claude cloud environment name is required")
		}
		fields["scope"] = cloudEnvironmentScope(shared)
		if _, ok := settings["networking"]; !ok {
			settings["networking"] = cloudEnvironmentNetworking{Type: "limited"}
		}
	}
	if len(settings) > 0 {
		settings["type"] = "cloud"
		fields["config"] = settings
	}
	if len(fields) == 0 {
		return nil, fmt.Errorf("Claude cloud environment update requires at least one setting")
	}
	return json.Marshal(fields)
}

func cloudEnvironmentSettings(doc ojson.Result) map[string]any {
	result := cloudScalarFields(doc, "id", "name", "description", "scope", "state", "created_at", "updated_at", "archived_at")
	cfg := doc.Get("config")
	if !cfg.IsObject() {
		return result
	}
	config := cloudScalarFields(cfg, "type")
	if network := cfg.Get("networking"); network.IsObject() {
		values := cloudScalarFields(network, "type", "allow_mcp_servers", "allow_package_managers")
		projectCloudEnvironmentLists(values, network, "allowed_hosts")
		config["networking"] = values
	}
	if packages := cfg.Get("packages"); packages.IsObject() {
		values := make(map[string]any)
		projectCloudEnvironmentLists(values, packages, "apt", "cargo", "gem", "go", "npm", "pip")
		config["packages"] = values
	}
	result["config"] = config
	return result
}

func projectCloudEnvironmentLists(dest map[string]any, source ojson.Result, keys ...string) {
	for _, key := range keys {
		if list := source.Get(key); list.IsArray() {
			values := make([]string, 0)
			for _, item := range list.Array() {
				if item.Type == ojson.String {
					values = append(values, item.String())
				}
			}
			dest[key] = values
		}
	}
}
