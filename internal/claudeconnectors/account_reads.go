package claudeconnectors

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	claudeauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth/claude"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/quota"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

type accountTool struct {
	grant, name, description string
	usage                    bool
	cloud                    cloudOperation
}

const usageURL = coreauth.ClaudeUsageURL

var accountToolsCatalog = []accountTool{
	{grant: claudeSkillsListGrant, name: "claude_account_skills", description: "List skill metadata from the selected Claude account"},
	{grant: claudeSkillsReadGrant, name: "claude_account_skill_read", description: "Read the root instructions of an enabled Claude account skill"},
	{grant: claudeSkillFilesGrant, name: "claude_account_skill_files", description: "List supporting files or read an exact file range from an enabled Claude account skill"},
	{grant: "claude.account.profile", name: "claude_account_profile", description: "Read the Claude account and subscription plan"},
	{grant: "claude.account.usage", name: "claude_account_usage", description: "Read Claude subscription usage, limits, and extra usage", usage: true},
	{grant: "claude.cloud.sessions.list", name: "claude_cloud_sessions", description: "List Claude Code cloud sessions with pagination", cloud: cloudSessionList},
	{grant: "claude.cloud.sessions.read", name: "claude_cloud_session", description: "Read metadata for a Claude Code cloud session by ID", cloud: cloudSessionDetail},
	{grant: "claude.cloud.sessions.events", name: "claude_cloud_session_events", description: "Read conversation messages and activity from a Claude Code cloud session", cloud: cloudSessionEvents},
	{grant: "claude.cloud.sessions.message", name: "claude_cloud_session_message", description: "Queue a user text message in a Claude Code cloud session", cloud: cloudSessionMessage},
	{grant: "claude.cloud.sessions.archive", name: "claude_cloud_session_archive", description: "Archive a Claude Code cloud session", cloud: cloudSessionArchive},
	{grant: "claude.cloud.sessions.rename", name: "claude_cloud_session_rename", description: "Rename a Claude Code cloud session", cloud: cloudSessionRename},
	{grant: "claude.cloud.sessions.restore", name: "claude_cloud_session_restore", description: "Restore an archived Claude Code cloud session", cloud: cloudSessionRestore},
	{grant: "claude.cloud.sessions.delete", name: "claude_cloud_session_delete", description: "Permanently delete a Claude Code cloud session and its data", cloud: cloudSessionDelete},
	{grant: "claude.cloud.environments.list", name: "claude_cloud_environments", description: "List cloud environments in the selected Claude workspace", cloud: cloudEnvironmentList},
	{grant: "claude.cloud.environments.read", name: "claude_cloud_environment", description: "Read the selected Claude cloud environment and its network and package configuration", cloud: cloudEnvironmentDetail},
	{grant: "claude.cloud.environments.create", name: "claude_cloud_environment_create", description: "Create an account-private Claude cloud environment", cloud: cloudEnvironmentCreate},
	{grant: "claude.cloud.environments.create_with_setup", name: "claude_cloud_environment_setup", description: "Create an account-private Claude Code environment with a startup script and environment variables", cloud: cloudEnvironmentCreateWithSetup},
	{grant: "claude.cloud.environments.update_setup", name: "claude_cloud_env_update_setup", description: "Edit the startup script or named environment variables of an existing private Claude Code environment", cloud: cloudEnvironmentUpdateSetup},
	{grant: "claude.cloud.environments.update", name: "claude_cloud_environment_update", description: "Update the name, description, networking, or packages of an account-private Claude cloud environment", cloud: cloudEnvironmentUpdate},
	{grant: "claude.cloud.environments.archive", name: "claude_cloud_environment_archive", description: "Archive an account-private Claude cloud environment", cloud: cloudEnvironmentArchive},
	{grant: "claude.cloud.environments.delete", name: "claude_cloud_environment_delete", description: "Permanently delete an account-private Claude cloud environment", cloud: cloudEnvironmentDelete},
	{grant: "claude.cloud.environments.create_shared", name: "claude_cloud_env_create_shared", description: "Create an organisation-shared Claude cloud environment visible to every member (the provider requires an Owner or admin role)", cloud: cloudEnvironmentCreateShared},
	{grant: "claude.cloud.environments.update_shared", name: "claude_cloud_env_update_shared", description: "Update an organisation-shared Claude cloud environment (the provider requires an Owner or admin role)", cloud: cloudEnvironmentUpdateShared},
	{grant: "claude.cloud.environments.archive_shared", name: "claude_cloud_env_archive_shared", description: "Archive an organisation-shared Claude cloud environment (the provider requires an Owner or admin role)", cloud: cloudEnvironmentArchiveShared},
	{grant: "claude.cloud.environments.delete_shared", name: "claude_cloud_env_delete_shared", description: "Permanently delete an organisation-shared Claude cloud environment (the provider requires an Owner or admin role)", cloud: cloudEnvironmentDeleteShared},
	{grant: "claude.cloud.sessions.create", name: "claude_cloud_session_create", description: "Start a new Claude Code session on a selected environment with a user prompt", cloud: cloudSessionCreate},
	{grant: cloudUltrareviewLaunchCapability, name: "claude_ultrareview_launch", description: "Start a hosted multi-agent Claude ultrareview of a GitHub pull request using one free review of the selected account; never bills overage", cloud: cloudUltrareviewLaunch},
	{grant: cloudUltrareviewReadCapability, name: "claude_ultrareview_result", description: "Read the progress and findings of a hosted Claude ultrareview started under the selected account", cloud: cloudUltrareviewResult},
	{grant: cloudUltrareviewPostCapability, name: "claude_ultrareview_post", description: "Post the findings of a finished Claude ultrareview as one comment on its GitHub pull request from the selected account's GitHub identity", cloud: cloudUltrareviewPost},
	{grant: cloudPullRequestSubscribeCapability, name: "claude_pr_subscribe", description: "Subscribe a Claude cloud session to a GitHub pull request so it receives the pull request's activity and may push fixes to its branch (auto-fix)", cloud: cloudPullRequestSubscribe},
	{grant: cloudPullRequestUnsubscribeCapability, name: "claude_pr_unsubscribe", description: "End a Claude cloud session's subscription to a GitHub pull request", cloud: cloudPullRequestUnsubscribe},
	{grant: cloudRepositoryCapability, name: "claude_cloud_session_from_repository", description: "Start a new Claude Code session in a private cloud environment with a GitHub repository checked out through the selected account's own GitHub authorisation", cloud: cloudSessionCreateFromRepository},
	{grant: cloudBundleCapability, name: "claude_cloud_session_from_bundle", description: "Upload a supplied Git bundle and start a new Claude Code session in a private cloud environment", cloud: cloudSessionCreateFromBundle},
	{grant: "claude.cloud.routines.list", name: "claude_cloud_routines", description: "List Claude Code scheduled tasks on the selected account", cloud: cloudRoutineList},
	{grant: "claude.cloud.routines.read", name: "claude_cloud_routine", description: "Read Claude Code scheduled task metadata by ID", cloud: cloudRoutineDetail},
	{grant: "claude.cloud.routines.runs", name: "claude_cloud_routine_runs", description: "List the sessions started by a Claude Code scheduled task", cloud: cloudRoutineRuns},
	{grant: "claude.cloud.routines.create", name: "claude_cloud_routine_create", description: "Create a disabled Claude Code scheduled task on the selected account", cloud: cloudRoutineCreate},
	{grant: "claude.cloud.routines.update", name: "claude_cloud_routine_update", description: "Change a scheduled task's name or schedule", cloud: cloudRoutineUpdate},
	{grant: "claude.cloud.routines.update_prompt", name: "claude_cloud_routine_update_prompt", description: "Replace the saved user prompt of an existing Claude Code scheduled task", cloud: cloudRoutineUpdatePrompt},
	{grant: "claude.cloud.routines.clear_connectors", name: "claude_cloud_routine_clear_mcp", description: "Remove every connector from a disabled Claude Code scheduled task", cloud: cloudRoutineClearConnectors},
	{grant: "claude.cloud.routines.set_enabled", name: "claude_cloud_routine_set_enabled", description: "Enable or pause a Claude Code scheduled task", cloud: cloudRoutineSetEnabled},
	{grant: "claude.cloud.routines.run", name: "claude_cloud_routine_run", description: "Start an immediate run of an existing Claude Code scheduled task", cloud: cloudRoutineRun},
	{grant: "claude.cloud.routines.delete", name: "claude_cloud_routine_delete", description: "Delete a Claude Code scheduled task", cloud: cloudRoutineDelete},
	{grant: "claude.cloud.runner_pools.list", name: "claude_cloud_runner_pools", description: "List self-hosted Claude Code runner pools and live runner counts for the selected account", cloud: cloudRunnerPools},
}

func accountToolTarget(auth *coreauth.Auth, read accountTool) target {
	namespace, label := "\x00subscription", "Claude Subscription"
	schema := json.RawMessage(`{"type":"object","additionalProperties":false}`)
	if isAccountSkillGrant(read.grant) {
		namespace, label = "\x00skills", "Claude Account Skills"
		switch read.grant {
		case claudeSkillsReadGrant:
			schema = skillReadSchema
		case claudeSkillFilesGrant:
			schema = skillFilesSchema
		}
	}
	if read.cloud != 0 {
		namespace, label = "\x00cloud", "Claude Code Cloud"
		schema = read.cloud.inputSchema()
	}
	entry := namedTarget(auth, namespace, label, tool{
		Name: read.name, Description: read.description,
		InputSchema: schema,
		Annotations: accountToolAnnotations(read.cloud),
	}, false)
	entry.accountTool = read
	return entry
}

func fetchSubscription(ctx context.Context, client *http.Client, token, endpoint string) (quota.UsageFetch, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return quota.UsageFetch{}, err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Anthropic-Beta", "oauth-2025-04-20")
	response, err := client.Do(request)
	if err != nil {
		return quota.UsageFetch{}, fmt.Errorf("Claude subscription request failed")
	}
	defer func() { _ = response.Body.Close() }()
	result := quota.UsageFetch{Status: response.StatusCode, RetryAfter: response.Header.Get("Retry-After"), Received: time.Now()}
	if response.StatusCode == http.StatusOK {
		body, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
		if err != nil || len(body) > maxResponseBytes || !json.Valid(body) {
			return quota.UsageFetch{}, fmt.Errorf("invalid Claude subscription response")
		}
		result.Body = body
	}
	return result, nil
}

func fetchSubscriptionJSON(ctx context.Context, client *http.Client, token, endpoint string) ([]byte, error) {
	result, err := fetchSubscription(ctx, client, token, endpoint)
	if err != nil {
		return nil, err
	}
	if result.Status != http.StatusOK {
		return nil, fmt.Errorf("Claude subscription request failed with HTTP %d", result.Status)
	}
	return result.Body, nil
}

func verifySubscriptionProfile(ctx context.Context, client *http.Client, auth *coreauth.Auth, token string) (claudeauth.OAuthProfile, error) {
	var profile claudeauth.OAuthProfile
	body, err := fetchSubscriptionJSON(ctx, client, token, claudeauth.ProfileURL)
	if err != nil {
		return profile, err
	}
	subject, _ := auth.Metadata["account_uuid"].(string)
	organization, _ := auth.Metadata["organization_uuid"].(string)
	if err := json.Unmarshal(body, &profile); err != nil || profile.Account.UUID == "" || profile.Organization.UUID == "" ||
		profile.Account.UUID != subject || profile.Organization.UUID != organization {
		return profile, fmt.Errorf("Claude subscription profile does not match the granted account")
	}
	return profile, nil
}

func invokeAccountTool(ctx context.Context, manager *coreauth.Manager, client *http.Client, auth *coreauth.Auth, token string, read accountTool, args map[string]json.RawMessage, stillAuthorized func() bool) (json.RawMessage, error) {
	if isAccountSkillGrant(read.grant) {
		return invokeAccountSkills(ctx, client, auth, token, read.grant, args, stillAuthorized)
	}
	if read.cloud != 0 {
		return invokeCloudSession(ctx, client, auth, token, read.cloud, args, stillAuthorized)
	}
	if len(args) != 0 {
		return nil, fmt.Errorf("Claude subscription reads do not accept arguments")
	}
	profile, err := verifySubscriptionProfile(ctx, client, auth, token)
	if err != nil {
		return nil, err
	}
	var result any = profile
	if read.usage {
		if !stillAuthorized() {
			return nil, fmt.Errorf("Claude account changed or access was revoked")
		}
		reading, err := manager.ReadClaudeUsageWith(ctx, auth, time.Now(), func(ctx context.Context) (quota.UsageFetch, error) {
			probe, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			return fetchSubscription(probe, client, token, usageURL)
		})
		if err != nil {
			return nil, err
		}
		if len(reading.Body) == 0 {
			return nil, fmt.Errorf("Claude subscription usage unavailable (HTTP %d); retry at %s", reading.Status, reading.RetryAt.UTC().Format(time.RFC3339))
		}
		doc := ojson.ParseBytes(reading.Body)
		if !doc.IsObject() || doc.Get("error").Exists() {
			return nil, fmt.Errorf("invalid Claude subscription usage response")
		}
		usage := make(map[string]json.RawMessage)
		doc.ForEach(func(field, value ojson.Result) bool {
			key := field.String()
			if key == "five_hour" || key == "seven_day" || strings.HasPrefix(key, "seven_day_") ||
				key == "limits" || key == "extra_usage" || key == "spend" {
				usage[key] = json.RawMessage(value.Raw)
			}
			return true
		})
		if len(usage) == 0 {
			return nil, fmt.Errorf("Claude subscription usage response has no supported data")
		}
		observed, err := json.Marshal(reading.Observed.UTC())
		if err != nil {
			return nil, err
		}
		usage["observed_at"] = observed
		if reading.Status != http.StatusOK {
			usage["stale"] = json.RawMessage("true")
		}
		result = usage
	}
	return accountToolResult(result)
}

func accountToolResult(result any) (json.RawMessage, error) {
	payload, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]any{
		"content":           []map[string]string{{"type": "text", "text": string(payload)}},
		"structuredContent": json.RawMessage(payload),
	})
}
