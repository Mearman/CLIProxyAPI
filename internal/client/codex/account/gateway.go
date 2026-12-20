// Package account exposes read-only Codex account operations under proxy grants.
package account

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/mcpgateway"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/oauthcapabilities"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

const ClientPath = "/codex/account/mcp"

type operation struct {
	grant       string
	name        string
	method      string
	description string
	params      any
}

const (
	hostedReadGrant = "codex.apps.read"
	listAppsMethod  = "app/list"
	readAppsMethod  = "app/read"
	listHostedReads = "cliproxy/apps/list-read-tools"
	callHostedRead  = "cliproxy/apps/call-read-tool"
)

var operations = []operation{
	{"codex.account.profile", "account_profile", "account/read", "Read the ChatGPT account profile and plan", map[string]bool{"refreshToken": false}},
	{"codex.account.limits", "account_limits", "account/rateLimits/read", "Read Codex rate-limit windows and available credits", nil},
	{"codex.account.usage", "account_usage", "account/usage/read", "Read ChatGPT account token usage and daily buckets", nil},
	{"codex.account.settings", "account_settings", codexAccountSettings, "Read saved Codex review, Git, and notification preferences", nil},
	{"codex.workspace.config.read", "workspace_configuration", codexWorkspaceConfiguration, "Read cloud-managed Codex defaults and requirements", nil},
	{"codex.account.workspace-messages", "workspace_messages", "account/workspaceMessages/read", "Read active ChatGPT workspace notices", nil},
	{"codex.apps.discover", "list_apps", listAppsMethod, "Discover ChatGPT app metadata, availability, and enabled state", nil},
	{"codex.apps.inspect", "app_metadata", readAppsMethod, "Read metadata and tool summaries for selected ChatGPT apps", nil},
	{"codex.apps.inspect", "installed_apps", "app/installed", "Read installed ChatGPT apps and their effective callable state", map[string]bool{"forceRefresh": true}},
	{hostedReadGrant, "app_read_tools", listHostedReads, "Discover authorized read-only hosted app tools and their input schemas", nil},
	{hostedReadGrant, "app_read_call", callHostedRead, "Call an authorized read-only hosted app tool by its discovered name", nil},
	{"codex.cloud.environments.list", "codex_cloud_environments", codexCloudEnvironments, "List environments in the selected account's legacy Codex Cloud workspace", nil},
	{"codex.cloud.tasks.list", "codex_cloud_tasks", codexCloudTasks, "List tasks in the selected account's legacy Codex Cloud workspace", nil},
	{"codex.cloud.tasks.read", "codex_cloud_task", codexCloudTask, "Read task status and turn metadata from legacy Codex Cloud", nil},
	{"codex.cloud.tasks.transcript", "codex_cloud_transcript", codexCloudTranscript, "Read user and assistant messages from a legacy Codex Cloud task", nil},
}

func (op operation) inputSchema() json.RawMessage {
	if schema := cloudReadSchema(op.method); schema != nil {
		return schema
	}
	switch op.method {
	case listHostedReads:
		return json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"query":{"type":"string","maxLength":256}}}`)
	case callHostedRead:
		return json.RawMessage(`{"type":"object","additionalProperties":false,"required":["tool","arguments"],"properties":{"tool":{"type":"string","minLength":1,"maxLength":256},"arguments":{"type":"object"}}}`)
	case readAppsMethod:
		return json.RawMessage(`{"type":"object","additionalProperties":false,"required":["appIds"],"properties":{"appIds":{"type":"array","minItems":1,"maxItems":100,"items":{"type":"string","minLength":1,"maxLength":256}}}}`)
	case listAppsMethod:
		return json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"cursor":{"type":"string","description":"Page cursor returned for this account","maxLength":4096},"limit":{"type":"integer","minimum":1,"maximum":100,"default":50}}}`)
	}
	return json.RawMessage(`{"type":"object","additionalProperties":false}`)
}

func (op operation) requestParams(args map[string]json.RawMessage) (any, error) {
	if cloudReadSchema(op.method) != nil {
		return cloudReadParams(op.method, args)
	}
	if op.method == listHostedReads || op.method == callHostedRead {
		return hostedReadParams(op.method, args)
	}
	if op.method == readAppsMethod {
		var ids []string
		if len(args) != 1 || json.Unmarshal(args["appIds"], &ids) != nil || len(ids) == 0 || len(ids) > 100 {
			return nil, fmt.Errorf("provide 1 to 100 Codex app IDs")
		}
		for _, id := range ids {
			if len(id) > 256 || strings.TrimSpace(id) == "" {
				return nil, fmt.Errorf("invalid Codex app ID")
			}
		}
		return map[string]any{"appIds": ids, "includeTools": true}, nil
	}
	if op.method != listAppsMethod {
		if len(args) != 0 {
			return nil, fmt.Errorf("Codex account tool does not accept arguments")
		}
		return op.params, nil
	}
	params := map[string]any{"limit": 50, "forceRefetch": true}
	for name, value := range args {
		switch name {
		case "cursor":
			var cursor string
			if err := json.Unmarshal(value, &cursor); err != nil || cursor == "" || len(cursor) > 4096 {
				return nil, fmt.Errorf("invalid Codex app page cursor")
			}
			params["cursor"] = cursor
		case "limit":
			var limit int
			if err := json.Unmarshal(value, &limit); err != nil || limit < 1 || limit > 100 {
				return nil, fmt.Errorf("invalid Codex app page limit")
			}
			params["limit"] = limit
		default:
			return nil, fmt.Errorf("unknown Codex app listing argument")
		}
	}
	return params, nil
}

type target struct {
	tool               mcpgateway.Tool
	operation          operation
	credential         *coreauth.Auth
	allowedHostedTools []string
}

type Gateway struct {
	manager    *coreauth.Manager
	config     func() *config.SDKConfig
	query      func(context.Context, string, *coreauth.Auth, string, any) (json.RawMessage, error)
	queryCloud func(context.Context, *config.SDKConfig, *coreauth.Auth, codexCloudRequest) (json.RawMessage, error)
	slots      chan struct{}
}

func New(manager *coreauth.Manager, currentConfig func() *config.SDKConfig) *Gateway {
	return &Gateway{manager: manager, config: currentConfig, query: queryAppServer, queryCloud: queryCodexCloud, slots: make(chan struct{}, 4)}
}

func (g *Gateway) targets(cfg *config.SDKConfig, principal string) []target {
	if cfg == nil || !filepath.IsAbs(cfg.CodexAccountAppServer) || g.manager == nil {
		return nil
	}
	var targets []target
	for alias, grants := range oauthcapabilities.ForPrincipal(cfg, principal) {
		binding := cfg.OAuthCapabilityAccounts[alias]
		if alias == "" || binding.Provider != "codex" {
			continue
		}
		credential, found := g.manager.GetByID(binding.CredentialID)
		if !found || !oauthcapabilities.Matches(binding, credential) || credential.AuthKind() != coreauth.AuthKindOAuth {
			continue
		}
		token, _ := credential.Metadata["access_token"].(string)
		if token == "" || token == credential.RejectedAccessToken {
			continue
		}
		accountKey := alias + "\x00" + binding.CredentialID + "\x00" + binding.Subject + "\x00" + binding.Organization
		for _, op := range operations {
			allowed := slices.Contains(grants, op.grant)
			var hostedTools []string
			if !allowed && op.grant == hostedReadGrant {
				hostedTools = exactHostedReadGrants(grants)
				allowed = len(hostedTools) > 0
			}
			if !allowed {
				continue
			}
			keyMaterial := accountKey
			if len(hostedTools) > 0 {
				keyMaterial += "\x00" + strings.Join(hostedTools, "\x00")
			}
			key := sha256.Sum256([]byte(keyMaterial))
			targets = append(targets, target{tool: mcpgateway.Tool{
				Name:        fmt.Sprintf("codex_%x_%s", key[:8], op.name),
				Description: fmt.Sprintf("%s for account %s.", op.description, alias),
				InputSchema: op.inputSchema(),
				Annotations: json.RawMessage(`{"readOnlyHint":true,"destructiveHint":false}`),
			}, operation: op, credential: credential, allowedHostedTools: hostedTools})
		}
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i].tool.Name < targets[j].tool.Name })
	return targets
}

// BindTools snapshots the advertised account identity for native tool loops.
func (g *Gateway) BindTools(principal string) []mcpgateway.BoundTool {
	if g == nil {
		return nil
	}
	var tools []mcpgateway.BoundTool
	for _, entry := range g.targets(g.config(), principal) {
		name, epoch := entry.tool.Name, entry.credential.RegistrationEpoch
		tools = append(tools, mcpgateway.BoundTool{
			Tool: entry.tool,
			Authorized: func() bool {
				return g.hasTarget(principal, name, epoch)
			},
			Call: func(ctx context.Context, args map[string]json.RawMessage) (json.RawMessage, error) {
				return g.callBound(ctx, principal, name, args, &epoch)
			},
		})
	}
	return tools
}

func (g *Gateway) hasTarget(principal, name string, epoch uint64) bool {
	return slices.ContainsFunc(g.targets(g.config(), principal), func(current target) bool {
		return current.tool.Name == name && current.credential.RegistrationEpoch == epoch
	})
}

func (g *Gateway) ServeClient(w http.ResponseWriter, r *http.Request, principal string) {
	if len(g.targets(g.config(), principal)) == 0 {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	mcpgateway.Serve(w, r, "cliproxy-codex-account", func(ctx context.Context) []mcpgateway.Tool {
		tools := make([]mcpgateway.Tool, 0)
		for _, entry := range g.targets(g.config(), principal) {
			tools = append(tools, entry.tool)
		}
		return tools
	}, func(ctx context.Context, name string, args map[string]json.RawMessage) (json.RawMessage, error) {
		return g.call(ctx, principal, name, args)
	})
}

func (g *Gateway) call(ctx context.Context, principal, name string, args map[string]json.RawMessage) (json.RawMessage, error) {
	return g.callBound(ctx, principal, name, args, nil)
}

func (g *Gateway) callBound(ctx context.Context, principal, name string, args map[string]json.RawMessage, epoch *uint64) (json.RawMessage, error) {
	select {
	case g.slots <- struct{}{}:
		defer func() { <-g.slots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	cfg := g.config()
	for _, entry := range g.targets(cfg, principal) {
		if entry.tool.Name != name || (epoch != nil && entry.credential.RegistrationEpoch != *epoch) {
			continue
		}
		params, err := entry.operation.requestParams(args)
		if err != nil {
			return nil, err
		}
		if read, ok := params.(hostedReadRequest); ok {
			read.allowed = entry.allowedHostedTools
			if entry.operation.method == callHostedRead && !read.permits(read.name) {
				return nil, mcpgateway.ErrUnknownTool
			}
			params = read
		}
		var result json.RawMessage
		if cloud, ok := params.(codexCloudRequest); ok {
			if _, err := g.query(ctx, cfg.CodexAccountAppServer, entry.credential, "account/read", nil); err != nil {
				return nil, err
			}
			if !g.hasTarget(principal, name, entry.credential.RegistrationEpoch) {
				return nil, mcpgateway.ErrUnknownTool
			}
			result, err = g.queryCloud(ctx, cfg, entry.credential, cloud)
		} else {
			result, err = g.query(ctx, cfg.CodexAccountAppServer, entry.credential, entry.operation.method, params)
		}
		if err != nil {
			return nil, err
		}
		if !g.hasTarget(principal, name, entry.credential.RegistrationEpoch) {
			return nil, mcpgateway.ErrUnknownTool
		}
		if entry.operation.method == callHostedRead {
			return result, nil
		}
		return json.Marshal(map[string]any{
			"content":           []map[string]string{{"type": "text", "text": string(result)}},
			"structuredContent": result,
		})
	}
	return nil, mcpgateway.ErrUnknownTool
}
