package claudeconnectors

import (
	"context"
	"crypto/sha256"
	"errors"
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
)

const (
	serverName = "cliproxy-oauth-connectors"
	ClientPath = "/claude/connectors/mcp"

	catalogTTL           = 5 * time.Minute
	transientRetryTTL    = 30 * time.Second
	transientRetryMaxTTL = 5 * time.Minute
	authFailureMaxTTL    = time.Hour
	defaultFirstListWait = 5 * time.Second
	maxConcurrentLists   = 12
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

type connectorListEntry struct {
	connectors []connector
	tokenHash  [32]byte
	epoch      uint64
	expires    time.Time
	failures   int
	lastErr    string
}

type toolListEntry struct {
	tools     []tool
	tokenHash [32]byte
	epoch     uint64
	expires   time.Time
	failures  int
	lastErr   string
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
	keptDir        string
	undelivered    map[[32]byte]undelivered
	connectorLists map[string]connectorListEntry
	connectorTools map[string]toolListEntry
	artifactTools  map[string]toolListEntry
	// inflight records when each active background listing started, and listed closes when it finishes.
	inflight      map[string]time.Time
	listed        map[string]chan struct{}
	listing       sync.WaitGroup
	listSem       chan struct{}
	firstListWait time.Duration
	now           func() time.Time
}

func New(manager *coreauth.Manager, currentConfig func() *config.SDKConfig) *Gateway {
	return &Gateway{
		manager:   manager,
		config:    currentConfig,
		voiceDial: dialClaudeVoice,
		client: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
		mixed:          make(map[[32]byte]mixedTurn),
		connectorLists: make(map[string]connectorListEntry),
		connectorTools: make(map[string]toolListEntry),
		artifactTools:  make(map[string]toolListEntry),
		inflight:       make(map[string]time.Time),
		listed:         make(map[string]chan struct{}),
		listSem:        make(chan struct{}, maxConcurrentLists),
		firstListWait:  defaultFirstListWait,
		now:            time.Now,
	}
}

func (g *Gateway) ensureListingMapsLocked() {
	if g.connectorLists == nil {
		g.connectorLists = make(map[string]connectorListEntry)
	}
	if g.connectorTools == nil {
		g.connectorTools = make(map[string]toolListEntry)
	}
	if g.artifactTools == nil {
		g.artifactTools = make(map[string]toolListEntry)
	}
	if g.inflight == nil {
		g.inflight = make(map[string]time.Time)
	}
	if g.listed == nil {
		g.listed = make(map[string]chan struct{})
	}
	if g.listSem == nil {
		g.listSem = make(chan struct{}, maxConcurrentLists)
	}
}

func (g *Gateway) nowTime() time.Time {
	if g.now != nil {
		return g.now()
	}
	return time.Now()
}

func (g *Gateway) firstWait() time.Duration {
	if g.firstListWait > 0 {
		return g.firstListWait
	}
	return defaultFirstListWait
}

func isAuthFailure(err error) bool {
	var se *statusError
	return errors.As(err, &se) && (se.status == http.StatusUnauthorized || se.status == http.StatusForbidden)
}

func failureBackoff(err error, failures int) time.Duration {
	if failures < 1 {
		failures = 1
	}
	if isAuthFailure(err) {
		switch failures {
		case 1:
			return 5 * time.Minute
		case 2:
			return 15 * time.Minute
		case 3:
			return 30 * time.Minute
		default:
			return authFailureMaxTTL
		}
	}
	shift := min(failures-1, 4)
	delay := transientRetryTTL << shift
	if delay > transientRetryMaxTTL {
		return transientRetryMaxTTL
	}
	return delay
}

func connectorListKey(authID string) string          { return "list:" + authID }
func artifactToolsKey(authID string) string          { return "artifacts:" + authID }
func connectorToolsKey(authID, connID string) string { return "tools:" + authID + "\x00" + connID }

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

type accountWork struct {
	auth        *coreauth.Auth
	token       string
	hash        [32]byte
	accounts    []accountGrant
	artifacts   bool
	connectors  bool
	listKey     string
	artifactKey string
	connList    []connector
	baseResults []target
}

func (g *Gateway) tools(ctx context.Context, principal string) []target {
	cfg := g.config()
	policy := capabilityPolicy(cfg, principal)
	if policy == nil {
		return nil
	}
	auths := g.manager.List()
	var work []accountWork
	for _, auth := range auths {
		token := tokenOf(auth)
		if token == "" {
			continue
		}
		accounts := policy.accounts(auth)
		if len(accounts) == 0 {
			continue
		}
		var baseResults []target
		artifacts, connectors := false, false
		for _, account := range accounts {
			for _, read := range accountToolsCatalog {
				if account.allows(read.grant) {
					baseResults = append(baseResults, accountToolTarget(auth, read).forAlias(account.alias))
				}
			}
			artifacts = artifacts || account.discoversArtifacts() ||
				(account.allows(artifactImportCapability) && policy.hasArtifactImportSource(account.alias, "claude.artifacts.read")) ||
				(account.allows(artifactAssetImportCapability) && policy.hasArtifactImportSource(account.alias, artifactAssetReadGrant))
			connectors = connectors || account.discoversConnectors()
		}
		work = append(work, accountWork{
			auth:        auth,
			token:       token,
			hash:        sha256.Sum256([]byte(token)),
			accounts:    accounts,
			artifacts:   artifacts,
			connectors:  connectors,
			listKey:     connectorListKey(auth.ID),
			artifactKey: artifactToolsKey(auth.ID),
			baseResults: baseResults,
		})
	}

	// Phase 1: start background discovery for every expired or cold connector list and Artifacts source without waiting.
	for i := range work {
		item := &work[i]
		if item.connectors {
			g.startConnectorListListing(ctx, item.auth, item.token, item.hash)
		}
		if item.artifacts {
			g.startArtifactListing(ctx, item.auth, item.token, item.hash)
		}
	}

	// Phase 2: wait only on cold connector lists (never warm/stale ones), then start all per-connector listings concurrently.
	for i := range work {
		item := &work[i]
		if !item.connectors {
			continue
		}
		g.waitIfCold(ctx, item.listKey, func() bool {
			return g.isColdConnectorList(item.auth.ID, item.auth.RegistrationEpoch)
		})
		g.mu.Lock()
		entry, known := g.connectorLists[item.auth.ID]
		g.mu.Unlock()
		if !known || entry.epoch != item.auth.RegistrationEpoch {
			continue
		}
		item.connList = entry.connectors
		for _, c := range item.connList {
			if !c.Eligible || c.ID == "" {
				continue
			}
			g.startConnectorToolsListing(ctx, item.auth, item.token, item.hash, c)
		}
	}

	// Phase 3: wait only on cold per-connector and cold Artifacts listings, then assemble targets from cache.
	var catalog []target
	for i := range work {
		item := &work[i]
		catalog = append(catalog, item.baseResults...)
		if !item.artifacts && !item.connectors {
			continue
		}
		var assembled []target
		if item.connectors {
			for _, c := range item.connList {
				if !c.Eligible || c.ID == "" {
					continue
				}
				rawKey := item.auth.ID + "\x00" + c.ID
				g.waitIfCold(ctx, connectorToolsKey(item.auth.ID, c.ID), func() bool {
					return g.isColdConnectorTools(rawKey, item.auth.RegistrationEpoch)
				})
				g.mu.Lock()
				entry, known := g.connectorTools[rawKey]
				g.mu.Unlock()
				if !known || entry.epoch != item.auth.RegistrationEpoch {
					continue
				}
				for _, t := range entry.tools {
					if t.Name == "" || len(t.InputSchema) == 0 || !c.allows(t.Name) {
						continue
					}
					assembled = append(assembled, namedTarget(item.auth, c.ID, c.Name, t, false))
				}
			}
		}
		if item.artifacts {
			g.waitIfCold(ctx, item.artifactKey, func() bool {
				return g.isColdArtifactTools(item.auth.ID, item.auth.RegistrationEpoch)
			})
			g.mu.Lock()
			entry, known := g.artifactTools[item.auth.ID]
			g.mu.Unlock()
			if known && entry.epoch == item.auth.RegistrationEpoch {
				assembled = append(assembled, buildArtifactTargets(item.auth, entry.tools)...)
			}
		}

		// Phase 4: apply per-account alias grants.
		for _, entry := range assembled {
			for _, account := range item.accounts {
				sourceCapability := artifactImportSourceCapability(entry.upstreamName)
				if account.allows(entry.capability()) &&
					(sourceCapability == "" || policy.hasArtifactImportSource(account.alias, sourceCapability)) {
					catalog = append(catalog, entry.forAlias(account.alias))
				}
			}
		}
	}

	sort.Slice(catalog, func(i, j int) bool { return catalog[i].Name < catalog[j].Name })
	return catalog
}

func (g *Gateway) isColdConnectorList(authID string, epoch uint64) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	entry, known := g.connectorLists[authID]
	return !known || entry.epoch != epoch
}

func (g *Gateway) isColdConnectorTools(rawKey string, epoch uint64) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	entry, known := g.connectorTools[rawKey]
	return !known || entry.epoch != epoch
}

func (g *Gateway) isColdArtifactTools(authID string, epoch uint64) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	entry, known := g.artifactTools[authID]
	return !known || entry.epoch != epoch
}

func (g *Gateway) waitIfCold(ctx context.Context, key string, isCold func() bool) {
	if !isCold() {
		return
	}
	g.mu.Lock()
	started, running := g.inflight[key]
	done := g.listed[key]
	g.mu.Unlock()
	if !running || done == nil {
		return
	}
	remaining := started.Add(g.firstWait()).Sub(g.nowTime())
	if remaining <= 0 {
		return
	}
	timer := time.NewTimer(remaining)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	case <-ctx.Done():
	}
}

func (g *Gateway) startConnectorListListing(ctx context.Context, auth *coreauth.Auth, token string, hash [32]byte) {
	key := connectorListKey(auth.ID)
	now := g.nowTime()
	g.mu.Lock()
	g.ensureListingMapsLocked()
	entry, known := g.connectorLists[auth.ID]
	needsRefresh := !known || entry.epoch != auth.RegistrationEpoch || entry.tokenHash != hash || !now.Before(entry.expires)
	if _, running := g.inflight[key]; !running && needsRefresh {
		g.inflight[key] = now
		g.listed[key] = make(chan struct{})
		g.listing.Add(1)
		sem := g.listSem
		go g.fetchConnectorList(context.WithoutCancel(ctx), sem, key, auth, token, hash)
	}
	g.mu.Unlock()
}

func (g *Gateway) fetchConnectorList(ctx context.Context, sem chan struct{}, key string, auth *coreauth.Auth, token string, hash [32]byte) {
	defer g.listing.Done()
	sem <- struct{}{}
	client := g.clientFor(ctx, auth)
	connectors, err := listConnectors(ctx, client, token)
	<-sem

	g.mu.Lock()
	prev, existed := g.connectorLists[auth.ID]
	now := g.nowTime()
	errText := ""
	failures := 0
	var logWarn bool
	if err != nil {
		errText = err.Error()
		if existed && prev.epoch == auth.RegistrationEpoch && prev.tokenHash == hash {
			failures = prev.failures + 1
		} else {
			failures = 1
		}
		logWarn = failures == 1 || errText != prev.lastErr
		preserved := prev.connectors
		if !existed || prev.epoch != auth.RegistrationEpoch {
			preserved = nil
		}
		g.connectorLists[auth.ID] = connectorListEntry{
			connectors: preserved,
			tokenHash:  hash,
			epoch:      auth.RegistrationEpoch,
			expires:    now.Add(failureBackoff(err, failures)),
			failures:   failures,
			lastErr:    errText,
		}
	} else {
		g.connectorLists[auth.ID] = connectorListEntry{
			connectors: connectors,
			tokenHash:  hash,
			epoch:      auth.RegistrationEpoch,
			expires:    now.Add(catalogTTL),
		}
		valid := make(map[string]bool, len(connectors))
		for _, c := range connectors {
			if c.Eligible && c.ID != "" {
				valid[auth.ID+"\x00"+c.ID] = true
			}
		}
		prefix := auth.ID + "\x00"
		for rawKey := range g.connectorTools {
			if !strings.HasPrefix(rawKey, prefix) || valid[rawKey] {
				continue
			}
			connID := strings.TrimPrefix(rawKey, prefix)
			if _, running := g.inflight[connectorToolsKey(auth.ID, connID)]; !running {
				delete(g.connectorTools, rawKey)
			}
		}
	}
	g.mu.Unlock()

	if err != nil {
		// Emit before closing listed so cold waiters observe the warning immediately.
		// The error carries the upstream status only, never the token or a response body.
		if logWarn {
			log.Warnf("claude connectors: listing the connectors of %s failed: %v", auth.ID, err)
		} else {
			log.Debugf("claude connectors: listing the connectors of %s failed: %v", auth.ID, err)
		}
	}
	g.finishListing(key)
}

func (g *Gateway) startConnectorToolsListing(ctx context.Context, auth *coreauth.Auth, token string, hash [32]byte, c connector) {
	rawKey := auth.ID + "\x00" + c.ID
	key := connectorToolsKey(auth.ID, c.ID)
	now := g.nowTime()
	g.mu.Lock()
	g.ensureListingMapsLocked()
	entry, known := g.connectorTools[rawKey]
	needsRefresh := !known || entry.epoch != auth.RegistrationEpoch || entry.tokenHash != hash || !now.Before(entry.expires)
	if _, running := g.inflight[key]; !running && needsRefresh {
		g.inflight[key] = now
		g.listed[key] = make(chan struct{})
		g.listing.Add(1)
		sem := g.listSem
		go g.fetchConnectorTools(context.WithoutCancel(ctx), sem, key, rawKey, auth, token, hash, c.ID)
	}
	g.mu.Unlock()
}

func (g *Gateway) fetchConnectorTools(ctx context.Context, sem chan struct{}, key, rawKey string, auth *coreauth.Auth, token string, hash [32]byte, connectorID string) {
	defer g.listing.Done()
	sem <- struct{}{}
	client := g.clientFor(ctx, auth)
	s := connectorSession(connectorID)
	tools, err := s.tools(ctx, client, token)
	<-sem

	g.mu.Lock()
	prev, existed := g.connectorTools[rawKey]
	now := g.nowTime()
	errText := ""
	failures := 0
	var logWarn bool
	if err != nil {
		errText = err.Error()
		if existed && prev.epoch == auth.RegistrationEpoch && prev.tokenHash == hash {
			failures = prev.failures + 1
		} else {
			failures = 1
		}
		logWarn = failures == 1 || errText != prev.lastErr
		preserved := prev.tools
		if !existed || prev.epoch != auth.RegistrationEpoch {
			preserved = nil
		}
		g.connectorTools[rawKey] = toolListEntry{
			tools:     preserved,
			tokenHash: hash,
			epoch:     auth.RegistrationEpoch,
			expires:   now.Add(failureBackoff(err, failures)),
			failures:  failures,
			lastErr:   errText,
		}
	} else {
		g.connectorTools[rawKey] = toolListEntry{
			tools:     tools,
			tokenHash: hash,
			epoch:     auth.RegistrationEpoch,
			expires:   now.Add(catalogTTL),
		}
	}
	g.mu.Unlock()

	if err != nil {
		if logWarn {
			log.Warnf("claude connectors: listing the tools of connector %s on %s failed: %v", connectorID, auth.ID, err)
		} else {
			log.Debugf("claude connectors: listing the tools of connector %s on %s failed: %v", connectorID, auth.ID, err)
		}
	}
	g.finishListing(key)
}

func (g *Gateway) startArtifactListing(ctx context.Context, auth *coreauth.Auth, token string, hash [32]byte) {
	key := artifactToolsKey(auth.ID)
	now := g.nowTime()
	g.mu.Lock()
	g.ensureListingMapsLocked()
	entry, known := g.artifactTools[auth.ID]
	needsRefresh := !known || entry.epoch != auth.RegistrationEpoch || entry.tokenHash != hash || !now.Before(entry.expires)
	if _, running := g.inflight[key]; !running && needsRefresh {
		g.inflight[key] = now
		g.listed[key] = make(chan struct{})
		g.listing.Add(1)
		sem := g.listSem
		go g.fetchArtifactTools(context.WithoutCancel(ctx), sem, key, auth, token, hash)
	}
	g.mu.Unlock()
}

func (g *Gateway) fetchArtifactTools(ctx context.Context, sem chan struct{}, key string, auth *coreauth.Auth, token string, hash [32]byte) {
	defer g.listing.Done()
	sem <- struct{}{}
	client := g.clientFor(ctx, auth)
	s := session{endpoint: artifactsURL}
	entries, err := s.tools(ctx, client, token)
	<-sem

	g.mu.Lock()
	prev, existed := g.artifactTools[auth.ID]
	now := g.nowTime()
	errText := ""
	failures := 0
	var logWarn bool
	if err != nil {
		errText = err.Error()
		if existed && prev.epoch == auth.RegistrationEpoch && prev.tokenHash == hash {
			failures = prev.failures + 1
		} else {
			failures = 1
		}
		logWarn = failures == 1 || errText != prev.lastErr
		preserved := prev.tools
		if !existed || prev.epoch != auth.RegistrationEpoch {
			preserved = nil
		}
		g.artifactTools[auth.ID] = toolListEntry{
			tools:     preserved,
			tokenHash: hash,
			epoch:     auth.RegistrationEpoch,
			expires:   now.Add(failureBackoff(err, failures)),
			failures:  failures,
			lastErr:   errText,
		}
	} else {
		g.artifactTools[auth.ID] = toolListEntry{
			tools:     entries,
			tokenHash: hash,
			epoch:     auth.RegistrationEpoch,
			expires:   now.Add(catalogTTL),
		}
	}
	g.mu.Unlock()

	if err != nil {
		if logWarn {
			log.Warnf("claude connectors: listing the artifact tools of %s failed: %v", auth.ID, err)
		} else {
			log.Debugf("claude connectors: listing the artifact tools of %s failed: %v", auth.ID, err)
		}
	}
	g.finishListing(key)
}

func (g *Gateway) finishListing(key string) {
	g.mu.Lock()
	if ch, ok := g.listed[key]; ok {
		close(ch)
		delete(g.listed, key)
	}
	delete(g.inflight, key)
	g.mu.Unlock()
}

func buildArtifactTargets(auth *coreauth.Auth, entries []tool) []target {
	var catalog []target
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
