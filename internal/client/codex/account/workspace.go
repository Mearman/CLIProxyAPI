package account

import (
	"fmt"
	"strings"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/pelletier/go-toml/v2"
)

const (
	codexWorkspaceConfiguration = "cliproxy/workspace/configuration"
	codexAccountSettings        = "cliproxy/account/settings"
)

func workspaceReadPath(method string) string {
	switch method {
	case codexWorkspaceConfiguration:
		return "/config/bundle"
	case codexAccountSettings:
		return "/settings/user"
	default:
		return ""
	}
}

type workspacePolicyLayer struct {
	ID     string         `json:"id,omitempty"`
	Name   string         `json:"name,omitempty"`
	Values map[string]any `json:"values"`
}

func managedWorkspaceConfiguration(doc ojson.Result) (json.RawMessage, error) {
	defaultsSource, requirementsSource := doc.Get("config_toml"), doc.Get("requirements_toml")
	if !defaultsSource.Exists() && !requirementsSource.Exists() {
		return nil, fmt.Errorf("Codex workspace response did not contain a configuration bundle")
	}
	defaults, err := workspacePolicyLayers(defaultsSource, false)
	if err != nil {
		return nil, err
	}
	requirements, err := workspacePolicyLayers(requirementsSource, true)
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]any{
		"defaults_configured":     len(defaults) != 0,
		"requirements_configured": len(requirements) != 0,
		"defaults":                defaults,
		"requirements":            requirements,
	})
}

func workspacePolicyLayers(value ojson.Result, requirements bool) ([]workspacePolicyLayer, error) {
	layers := []workspacePolicyLayer{}
	switch {
	case !value.Exists() || value.Raw == "null":
		return layers, nil
	case value.Type == ojson.String:
		if strings.TrimSpace(value.String()) == "" {
			return layers, nil
		}
		projected, err := workspacePolicyTOML(value.String(), requirements)
		if err != nil {
			return nil, err
		}
		return append(layers, workspacePolicyLayer{Values: projected}), nil
	case value.IsObject() && value.Get("enterprise_managed").IsArray():
		// Codex receives enterprise fragments in descending priority order.
		for _, fragment := range value.Get("enterprise_managed").Array() {
			id, name, contents := fragment.Get("id"), fragment.Get("name"), fragment.Get("contents")
			if id.Type != ojson.String || name.Type != ojson.String || contents.Type != ojson.String {
				return nil, fmt.Errorf("invalid Codex workspace policy fragment")
			}
			projected, err := workspacePolicyTOML(contents.String(), requirements)
			if err != nil {
				return nil, err
			}
			layers = append(layers, workspacePolicyLayer{ID: id.String(), Name: name.String(), Values: projected})
		}
		return layers, nil
	default:
		return nil, fmt.Errorf("invalid Codex workspace configuration bundle")
	}
}

func workspacePolicyTOML(text string, requirements bool) (map[string]any, error) {
	var policy map[string]any
	if err := toml.Unmarshal([]byte(text), &policy); err != nil {
		return nil, fmt.Errorf("invalid Codex workspace policy TOML")
	}
	if requirements {
		return workspacePolicyFields(policy,
			[]string{"allow_local", "allow_remote_control", "allow_appshots", "allow_browser_and_computer_use", "allow_managed_hooks_only"},
			[]string{"default_permissions"},
			[]string{"allowed_approval_policies", "allowed_approvals_reviewers", "allowed_sandbox_modes", "allowed_web_search_modes"},
			[]string{"features", "allowed_permission_profiles"}), nil
	}
	return workspacePolicyFields(policy, nil,
		[]string{"approval_policy", "approvals_reviewer", "sandbox_mode", "default_permissions", "web_search",
			"model", "model_reasoning_effort", "service_tier", "personality"},
		nil, []string{"features"}), nil
}

func workspacePolicyFields(policy map[string]any, bools, stringKeys, lists, flagTables []string) map[string]any {
	projected := make(map[string]any)
	for _, key := range bools {
		if value, ok := policy[key].(bool); ok {
			projected[key] = value
		}
	}
	for _, key := range stringKeys {
		if value, ok := policy[key].(string); ok {
			projected[key] = value
		}
	}
	for _, key := range lists {
		if values, ok := policy[key].([]any); ok {
			list := make([]string, 0, len(values))
			for _, value := range values {
				if text, ok := value.(string); ok {
					list = append(list, text)
				}
			}
			if len(list) == len(values) {
				projected[key] = list
			}
		}
	}
	for _, key := range flagTables {
		if table, ok := policy[key].(map[string]any); ok {
			flags := make(map[string]bool)
			for name, value := range table {
				if enabled, ok := value.(bool); ok {
					flags[name] = enabled
				}
			}
			projected[key] = flags
		}
	}
	return projected
}

func codexAccountPreferences(doc ojson.Result) (json.RawMessage, error) {
	if !doc.IsObject() {
		return nil, fmt.Errorf("invalid Codex account settings response")
	}
	settings := map[string]any{}
	for _, key := range []string{
		"allow_credits_for_code_reviews", "allow_credits_for_security_reviews", "alpha_opt_in", "code_attribution_console_enabled",
		"codex_notifications_console_enabled", "commit_attribution_enabled", "communication_guide_enabled", "exhaustive_code_review",
	} {
		if value := doc.Get(key); value.Type == ojson.True || value.Type == ojson.False {
			settings[key] = value.Bool()
		}
	}
	for _, key := range []string{"branch_format", "code_review_preference", "code_review_trigger_policy", "git_diff_mode"} {
		if value := doc.Get(key); value.Type == ojson.String {
			settings[key] = value.String()
		}
	}
	for _, key := range []string{"communication_guide", "custom_instructions"} {
		if value := doc.Get(key); value.Exists() {
			settings[key+"_configured"] = value.Type == ojson.String && strings.TrimSpace(value.String()) != ""
		}
	}
	if security := doc.Get("security_review"); security.IsObject() {
		review := map[string]string{}
		for _, key := range []string{"manual_severity_threshold", "preference", "severity_threshold", "trigger_policy"} {
			if value := security.Get(key); value.Type == ojson.String {
				review[key] = value.String()
			}
		}
		settings["security_review"] = review
	}
	if len(settings) == 0 {
		return nil, fmt.Errorf("Codex account settings response did not contain recognized preferences")
	}
	return json.Marshal(settings)
}
