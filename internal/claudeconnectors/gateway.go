package claudeconnectors

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/gorilla/websocket"
	codexaccount "github.com/router-for-me/CLIProxyAPI/v8/internal/client/codex/account"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/mcpgateway"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/remotemcp"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor/helps"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sync/errgroup"
)

const (
	serverName = "cliproxy-oauth-connectors"
	ClientPath = "/claude/connectors/mcp"
)

type target struct {
	tool
	authID       string
	epoch        uint64
	connectorID  string
	artifact     bool
	accountLogin [32]byte
	accountTool  accountTool
	alias        string
	upstreamName string
}

type accountCatalog struct {
	tools      []target
	tokenHash  [32]byte
	epoch      uint64
	expires    time.Time
	artifacts  bool
	connectors bool
}

type Gateway struct {
	// Ledger records the connector calls run for Messages clients; nil records nothing.
	Ledger        *CallLedger
	CodexAccounts *codexaccount.Gateway
	RemoteMCP     *remotemcp.Gateway
	manager       *coreauth.Manager
	config        func() *config.SDKConfig
	client        *http.Client
	voiceDial     func(context.Context, string, string, http.Header) (*websocket.Conn, *http.Response, error)
	mu            sync.Mutex
	mixed         map[[32]byte]mixedTurn
	// keptDir holds the kept turns on disk; empty keeps them in memory only.
	keptDir     string
	undelivered map[[32]byte]undelivered
	catalogs    map[string]accountCatalog
}

func New(manager *coreauth.Manager, currentConfig func() *config.SDKConfig) *Gateway {
	return &Gateway{
		manager:   manager,
		config:    currentConfig,
		voiceDial: dialClaudeVoice,
		client: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
		mixed:    make(map[[32]byte]mixedTurn),
		catalogs: make(map[string]accountCatalog),
	}
}

func (g *Gateway) clientFor(ctx context.Context, auth *coreauth.Auth) *http.Client {
	cfg := g.config()
	if cfg == nil || (auth.ProxyURL == "" && cfg.ProxyURL == "") {
		return g.client
	}
	client := helps.NewProxyAwareHTTPClient(ctx, &config.Config{SDKConfig: *cfg}, auth, 0)
	client.CheckRedirect = g.client.CheckRedirect
	return client
}

func tokenOf(auth *coreauth.Auth) string {
	if auth == nil || auth.Provider != "claude" || auth.Disabled || auth.Status == coreauth.StatusDisabled {
		return ""
	}
	base := auth.Attributes["base_url"]
	if auth.Attributes["api_key"] != "" || (base != "" && strings.TrimRight(base, "/") != "https://api.anthropic.com") {
		return ""
	}
	token, _ := auth.Metadata["access_token"].(string)
	if !strings.HasPrefix(token, "sk-ant-oat") || token == auth.RejectedAccessToken {
		return ""
	}
	return token
}

func (g *Gateway) tools(ctx context.Context, principal string) []target {
	cfg := g.config()
	policy := capabilityPolicy(cfg, principal)
	if policy == nil {
		return nil
	}
	auths := g.manager.List()
	group, ctx := errgroup.WithContext(ctx)
	group.SetLimit(6)
	results := make([][]target, len(auths))
	for i, auth := range auths {
		token := tokenOf(auth)
		if token == "" {
			continue
		}
		accounts := policy.accounts(auth)
		if len(accounts) == 0 {
			continue
		}
		artifacts, connectors := false, false
		for _, account := range accounts {
			for _, read := range accountToolsCatalog {
				if account.allows(read.grant) {
					results[i] = append(results[i], accountToolTarget(auth, read).forAlias(account.alias))
				}
			}
			artifacts = artifacts || account.discoversArtifacts() ||
				(account.allows(artifactImportCapability) && policy.hasArtifactImportSource(account.alias, "claude.artifacts.read")) ||
				(account.allows(artifactAssetImportCapability) && policy.hasArtifactImportSource(account.alias, artifactAssetReadGrant))
			connectors = connectors || account.discoversConnectors()
		}
		if !artifacts && !connectors {
			continue
		}
		group.Go(func() error {
			for _, entry := range g.accountTools(ctx, auth, token, artifacts, connectors) {
				for _, account := range accounts {
					sourceCapability := artifactImportSourceCapability(entry.upstreamName)
					if account.allows(entry.capability()) &&
						(sourceCapability == "" || policy.hasArtifactImportSource(account.alias, sourceCapability)) {
						results[i] = append(results[i], entry.forAlias(account.alias))
					}
				}
			}
			return nil
		})
	}
	_ = group.Wait()
	var catalog []target
	for _, tools := range results {
		catalog = append(catalog, tools...)
	}
	sort.Slice(catalog, func(i, j int) bool { return catalog[i].Name < catalog[j].Name })
	return catalog
}

func (g *Gateway) accountTools(ctx context.Context, auth *coreauth.Auth, token string, artifacts, discoverConnectors bool) []target {
	hash := sha256.Sum256([]byte(token))
	g.mu.Lock()
	cached := g.catalogs[auth.ID]
	g.mu.Unlock()
	if cached.epoch == auth.RegistrationEpoch && cached.tokenHash == hash && cached.artifacts == artifacts && cached.connectors == discoverConnectors && time.Now().Before(cached.expires) {
		return cached.tools
	}
	client := g.clientFor(ctx, auth)
	var connectors []connector
	var err error
	if discoverConnectors {
		connectors, err = listConnectors(ctx, client, token)
	}
	if err != nil {
		// The error carries the upstream status only, never the token or a response body.
		log.Warnf("claude connectors: listing the connectors of %s failed: %v", auth.ID, err)
	}
	if err != nil && !artifacts {
		return nil
	}
	catalog := make([]target, 0)
	ttl := 5 * time.Minute
	if err != nil {
		ttl = 30 * time.Second
	}
	for _, connector := range connectors {
		if !connector.Eligible || connector.ID == "" {
			continue
		}
		s := connectorSession(connector.ID)
		tools, errList := s.tools(ctx, client, token)
		if errList != nil {
			log.Warnf("claude connectors: listing the tools of connector %s on %s failed: %v", connector.ID, auth.ID, errList)
			ttl = 30 * time.Second
			continue
		}
		for _, entry := range tools {
			if entry.Name == "" || len(entry.InputSchema) == 0 || !connector.allows(entry.Name) {
				continue
			}
			catalog = append(catalog, namedTarget(auth, connector.ID, connector.Name, entry, false))
		}
	}
	if artifacts {
		s := session{endpoint: artifactsURL}
		entries, errArtifacts := s.tools(ctx, client, token)
		if errArtifacts != nil {
			log.Warnf("claude connectors: listing the artifact tools of %s failed: %v", auth.ID, errArtifacts)
			ttl = 30 * time.Second
		} else {
			canUpload := slices.ContainsFunc(entries, func(entry tool) bool {
				return entry.Name == "authorize_upload" && len(entry.InputSchema) != 0
			})
			for _, entry := range entries {
				if entry.Name == artifactCreateFilesTool {
					continue
				}
				if entry.Name == artifactPublishFilesTool || entry.Name == artifactUploadAssetsTool {
					if !canUpload || len(entry.InputSchema) == 0 {
						continue
					}
					if entry.Name == artifactPublishFilesTool {
						copyTool := tool{
							Name:        artifactImportTool,
							Description: "Copy files from a version on another granted Claude account into a private Artifact patch.",
							InputSchema: json.RawMessage(artifactImportSchema),
							Annotations: entry.Annotations,
						}
						catalog = append(catalog, namedTarget(auth, "", "Claude Artifacts", copyTool, true))
						create := entry
						create.Name = artifactCreateFilesTool
						catalog = append(catalog, namedTarget(auth, "", "Claude Artifacts", artifactFileTool(create), true))
					}
					if entry.Name == artifactUploadAssetsTool {
						copyTool := tool{
							Name:        artifactAssetImportTool,
							Description: "Copy assets from another granted Claude account into a private Artifact.",
							InputSchema: json.RawMessage(artifactAssetImportSchema),
							Annotations: entry.Annotations,
						}
						catalog = append(catalog, namedTarget(auth, "", "Claude Artifacts", copyTool, true))
					}
					entry = artifactFileTool(entry)
				}
				if len(entry.InputSchema) != 0 && (artifactBuiltinCapability(entry.Name) != "" || artifactInspectTool(entry)) {
					catalog = append(catalog, namedTarget(auth, "", "Claude Artifacts", entry, true))
				}
			}
		}
	}
	if ctx.Err() == nil {
		g.mu.Lock()
		g.catalogs[auth.ID] = accountCatalog{tools: catalog, tokenHash: hash, epoch: auth.RegistrationEpoch, expires: time.Now().Add(ttl), artifacts: artifacts, connectors: discoverConnectors}
		g.mu.Unlock()
	}
	return catalog
}

func namedTarget(auth *coreauth.Auth, connectorID, label string, entry tool, artifact bool) target {
	if artifact {
		switch entry.Name {
		case "publish_version":
			entry.Description = "Create a new private Claude Artifact from HTML content."
			entry.InputSchema = json.RawMessage(privateArtifactInputSchema)
		case "reply_comment", "reply_shared_comment", "resolve_comment":
			doc := ojson.NewDoc(entry.InputSchema)
			_ = doc.Delete("properties.asked_in")
			entry.InputSchema = json.RawMessage(doc.Bytes())
		}
	}
	exposed := entry
	// Artifact targets use the empty connector ID. Real connectors require a nonempty ID.
	id := sha256.Sum256([]byte(auth.ID + "\x00" + connectorID + "\x00" + entry.Name))
	exposed.Name = fmt.Sprintf("mcp__cliproxy__%x_%s", id[:6], toolSlug(entry.Name))
	account := sha256.Sum256([]byte(auth.ID))
	exposed.Description = fmt.Sprintf("%s (Claude account %x). %s", label, account[:4], entry.Description)
	result := target{tool: exposed, authID: auth.ID, epoch: auth.RegistrationEpoch, connectorID: connectorID, artifact: artifact, upstreamName: entry.Name}
	result.accountLogin = artifactIdentity(auth, tokenOf(auth))
	return result
}

func toolSlug(name string) string {
	name = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' {
			return r
		}
		return '_'
	}, name)
	return name[:min(len(name), 36)]
}

func (s *session) tools(ctx context.Context, client *http.Client, token string) ([]tool, error) {
	if err := s.initialize(ctx, client, token); err != nil {
		return nil, err
	}
	return s.listTools(ctx, client, token)
}

func (s *session) listTools(ctx context.Context, client *http.Client, token string) ([]tool, error) {
	var tools []tool
	seen := make(map[string]bool)
	cursor := ""
	for {
		params := map[string]string{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		raw, _, err := s.request(ctx, client, token, "tools/list", params)
		if err != nil {
			return nil, err
		}
		var page struct {
			Tools      []tool `json:"tools"`
			NextCursor string `json:"nextCursor"`
		}
		if errDecode := json.Unmarshal(raw, &page); errDecode != nil {
			return nil, errDecode
		}
		tools = append(tools, page.Tools...)
		cursor = page.NextCursor
		if cursor == "" {
			return tools, nil
		}
		if seen[cursor] {
			return nil, fmt.Errorf("Claude connector repeated a tool-list cursor")
		}
		seen[cursor] = true
	}
}

// ServeClient handles a request authenticated by the server's native access middleware.
func (g *Gateway) ServeClient(w http.ResponseWriter, r *http.Request, principal string) {
	if g.manager == nil || capabilityPolicy(g.config(), principal) == nil {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	mcpgateway.Serve(w, r, serverName, func(ctx context.Context) []mcpgateway.Tool {
		tools := make([]mcpgateway.Tool, 0)
		for _, entry := range g.tools(ctx, principal) {
			tools = append(tools, entry.tool)
		}
		return tools
	}, func(ctx context.Context, name string, arguments map[string]json.RawMessage) (json.RawMessage, error) {
		return g.call(ctx, principal, name, arguments)
	})
}

func (g *Gateway) call(ctx context.Context, principal, name string, arguments map[string]json.RawMessage) (json.RawMessage, error) {
	for _, entry := range g.tools(ctx, principal) {
		if entry.Name == name {
			return g.invoke(ctx, principal, entry, arguments)
		}
	}
	return nil, fmt.Errorf("Claude connector tool is unavailable: %w", mcpgateway.ErrUnknownTool)
}

func (g *Gateway) invoke(ctx context.Context, principal string, entry target, arguments map[string]json.RawMessage) (json.RawMessage, error) {
	auth, token := g.authorizedTarget(principal, entry)
	if token == "" {
		return nil, fmt.Errorf("Claude connector account is unavailable or access was revoked")
	}
	client := g.clientFor(ctx, auth)
	if entry.accountTool.grant != "" {
		switch entry.accountTool.cloud {
		case cloudEnvironmentUpdateSetup, cloudEnvironmentUpdate, cloudEnvironmentArchive, cloudEnvironmentDelete,
			cloudEnvironmentUpdateShared, cloudEnvironmentArchiveShared, cloudEnvironmentDeleteShared:
			var id string
			if json.Unmarshal(arguments["environment_id"], &id) == nil && validCloudResourceID(id, "env_", "ccpool_") {
				unlock, err := lockCloudEnvironment(ctx, id)
				if err != nil {
					return nil, err
				}
				defer unlock()
			}
		}
		stillAuthorized := func() bool {
			_, currentToken := g.authorizedTarget(principal, entry)
			return currentToken == token
		}
		if !stillAuthorized() {
			return nil, fmt.Errorf("Claude account changed or access was revoked")
		}
		result, err := invokeAccountTool(ctx, client, auth, token, entry.accountTool, arguments, stillAuthorized)
		if err != nil {
			return nil, err
		}
		if !stillAuthorized() {
			return nil, fmt.Errorf("Claude account changed or access was revoked")
		}
		return result, nil
	}

	if entry.artifact {
		switch entry.upstreamName {
		case artifactImportTool:
			return g.importArtifactFiles(ctx, principal, entry, arguments)
		case artifactAssetImportTool:
			return g.importArtifactAssets(ctx, principal, entry, arguments)
		}
	}
	if entry.artifact && (entry.upstreamName == artifactCreateFilesTool || entry.upstreamName == artifactPublishFilesTool || entry.upstreamName == artifactUploadAssetsTool) {
		return g.publishArtifactFiles(ctx, client, principal, entry, token, arguments)
	}

	s := connectorSession(entry.connectorID)
	if entry.artifact {
		if artifactBuiltinCapability(entry.upstreamName) != "" {
			if err := validateArtifactCall(entry.upstreamName, arguments); err != nil {
				return nil, err
			}
		}
		s = session{endpoint: artifactsURL}
	} else {
		catalog, err := listConnectors(ctx, client, token)
		if err != nil || !connectorAllows(catalog, entry.connectorID, entry.upstreamName) {
			return nil, fmt.Errorf("Claude connector tool is unavailable or requires approval")
		}
	}
	if err := s.initialize(ctx, client, token); err == nil {
		if entry.artifact && artifactBuiltinCapability(entry.upstreamName) == "" {
			current, errList := s.listTools(ctx, client, token)
			if errList != nil || !slices.ContainsFunc(current, func(candidate tool) bool {
				return candidate.Name == entry.upstreamName && artifactInspectTool(candidate)
			}) {
				return nil, fmt.Errorf("Claude Artifact tool is unavailable for read-only inspection")
			}
		}
		if _, currentToken := g.authorizedTarget(principal, entry); currentToken != token {
			return nil, fmt.Errorf("Claude connector account changed or access was revoked")
		}
		if arguments == nil {
			arguments = map[string]json.RawMessage{}
		}
		raw, _, errCall := s.request(ctx, client, token, "tools/call", map[string]any{
			"name": entry.upstreamName, "arguments": arguments,
		})
		if errCall == nil {
			return raw, nil
		}
	}
	return nil, fmt.Errorf("Claude connector request failed")
}

func connectorAllows(catalog []connector, connectorID, toolName string) bool {
	for _, connector := range catalog {
		if connector.ID == connectorID {
			return connector.allows(toolName)
		}
	}
	return false
}
