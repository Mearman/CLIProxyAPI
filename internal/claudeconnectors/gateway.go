package claudeconnectors

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor/helps"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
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
	manager  *coreauth.Manager
	config   func() *config.SDKConfig
	client   *http.Client
	mu       sync.Mutex
	mixed    map[[32]byte]mixedTurn
	catalogs map[string]accountCatalog
}

func New(manager *coreauth.Manager, currentConfig func() *config.SDKConfig) *Gateway {
	return &Gateway{
		manager: manager,
		config:  currentConfig,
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
	auths := g.manager.List()
	cfg := g.config()
	policy := capabilityPolicy(cfg, principal)
	if policy == nil {
		return nil
	}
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
			artifacts = artifacts || account.allows("claude.artifacts.read") || account.allows("claude.artifacts.edit") || account.allows("claude.artifacts.create") || account.allows(artifactInspectCapability)
			connectors = connectors || account.discoversConnectors()
		}
		if !artifacts && !connectors {
			continue
		}
		group.Go(func() error {
			for _, entry := range g.accountTools(ctx, auth, token, artifacts, connectors) {
				for _, account := range accounts {
					if account.allows(entry.capability()) {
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
		if entries, errArtifacts := s.tools(ctx, client, token); errArtifacts == nil {
			for _, entry := range entries {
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
	g.serveMCP(w, r, principal)
}

func (g *Gateway) serveMCP(w http.ResponseWriter, r *http.Request, principal string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var msg struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxResponseBytes))
	if err := decoder.Decode(&msg); err != nil || msg.JSONRPC != "2.0" || decoder.Decode(new(any)) != io.EOF {
		writeRPC(w, nil, nil, -32600, "Invalid MCP request")
		return
	}
	if len(msg.ID) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	switch msg.Method {
	case "initialize":
		var params struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(msg.Params, &params)
		version := protocolVersion
		if params.ProtocolVersion == "2025-06-18" || params.ProtocolVersion == "2025-03-26" {
			version = params.ProtocolVersion
		}
		writeRPC(w, msg.ID, map[string]any{
			"protocolVersion": version,
			"serverInfo":      map[string]string{"name": serverName, "version": "1"},
			"capabilities":    map[string]any{"tools": map[string]any{}},
		}, 0, "")
	case "ping":
		writeRPC(w, msg.ID, map[string]any{}, 0, "")
	case "tools/list":
		tools := make([]tool, 0)
		for _, entry := range g.tools(r.Context(), principal) {
			tools = append(tools, entry.tool)
		}
		writeRPC(w, msg.ID, map[string]any{"tools": tools}, 0, "")
	case "tools/call":
		g.call(w, r, principal, msg.ID, msg.Params)
	default:
		writeRPC(w, msg.ID, nil, -32601, "Unknown MCP method")
	}
}

func (g *Gateway) call(w http.ResponseWriter, r *http.Request, principal string, id, params json.RawMessage) {
	var call struct {
		Name      string                     `json:"name"`
		Arguments map[string]json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(params, &call); err != nil || call.Name == "" {
		writeRPC(w, id, nil, -32602, "Invalid MCP tool call")
		return
	}
	for _, entry := range g.tools(r.Context(), principal) {
		if entry.Name != call.Name {
			continue
		}
		result, err := g.invoke(r.Context(), principal, entry, call.Arguments)
		if err != nil {
			writeRPC(w, id, nil, -32603, err.Error())
		} else {
			writeRPC(w, id, result, 0, "")
		}
		return
	}
	writeRPC(w, id, nil, -32602, "Claude connector tool is unavailable")
}

func (g *Gateway) invoke(ctx context.Context, principal string, entry target, arguments map[string]json.RawMessage) (json.RawMessage, error) {
	auth, token := g.authorizedTarget(principal, entry)
	if token == "" {
		return nil, fmt.Errorf("Claude connector account is unavailable or access was revoked")
	}
	client := g.clientFor(ctx, auth)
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
		if entry.artifact && entry.capability() == artifactInspectCapability {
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

func writeRPC(w http.ResponseWriter, id json.RawMessage, result any, code int, message string) {
	response := map[string]any{"jsonrpc": "2.0", "id": id}
	if code == 0 {
		response["result"] = result
	} else {
		response["error"] = map[string]any{"code": code, "message": message}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(response)
}
