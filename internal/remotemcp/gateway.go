package remotemcp

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/mcpgateway"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/oauthcapabilities"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor/helps"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sync/errgroup"
)

const (
	// ClientPath is the MCP endpoint listing the tools granted to the calling client.
	ClientPath = "/remote/mcp"
	// maxToolName is the longest tool name the Messages API accepts.
	maxToolName = 64

	catalogTTL      = 5 * time.Minute
	catalogRetryTTL = 30 * time.Second
	// expiryMargin renews an access token before a request made with it could outlive it.
	expiryMargin = 5 * time.Minute
)

type accessToken struct {
	refreshHash [32]byte
	value       string
	expires     time.Time
}

type catalog struct {
	tools   []mcpgateway.Tool
	err     error
	expires time.Time
}

type account struct {
	alias   string
	auth    *coreauth.Auth
	allowed []string
}

type target struct {
	tool    mcpgateway.Tool
	account account
	server  server
	// upstream is the server's own name for the tool, empty for a tool the proxy provides itself.
	upstream   string
	capability string
	local      func(context.Context, *Gateway, account, map[string]json.RawMessage) (json.RawMessage, error)
}

// Gateway serves the granted remote MCP tools.
type Gateway struct {
	manager *coreauth.Manager
	config  func() *config.SDKConfig
	client  *http.Client
	// gmailAPI is the Gmail REST origin, which the attachment tools use.
	gmailAPI string

	mu       sync.Mutex
	tokens   map[string]accessToken
	catalogs map[string]catalog
}

// New returns a gateway over the stored accounts.
func New(manager *coreauth.Manager, currentConfig func() *config.SDKConfig) *Gateway {
	return &Gateway{
		manager: manager, config: currentConfig, gmailAPI: "https://gmail.googleapis.com",
		client: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		tokens: make(map[string]accessToken), catalogs: make(map[string]catalog),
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

func metadata(auth *coreauth.Auth, key string) string {
	value, _ := auth.Metadata[key].(string)
	return value
}

func grantedScopes(auth *coreauth.Auth) []string {
	switch values := auth.Metadata["scopes"].(type) {
	case []string:
		return values
	case []any:
		out := make([]string, 0, len(values))
		for _, value := range values {
			if scope, ok := value.(string); ok {
				out = append(out, scope)
			}
		}
		return out
	}
	return nil
}

// reaches reports whether the account signed in to the server's authorization server and consented to any of its scopes.
func reaches(auth *coreauth.Auth, s server) bool {
	if metadata(auth, "oauth") != s.oauth {
		return false
	}
	granted := grantedScopes(auth)
	return len(s.scopes) == 0 || slices.ContainsFunc(s.scopes, func(scope string) bool { return slices.Contains(granted, scope) })
}

func (g *Gateway) token(ctx context.Context, auth *coreauth.Auth) (string, error) {
	refresh := metadata(auth, "refresh_token")
	if refresh == "" {
		return "", errors.New("account holds no refresh token; sign it in again with --mcp-login")
	}
	hash := sha256.Sum256([]byte(refresh))
	g.mu.Lock()
	cached := g.tokens[auth.ID]
	g.mu.Unlock()
	if cached.refreshHash == hash && time.Now().Before(cached.expires) {
		return cached.value, nil
	}
	cfg := g.config()
	if cfg == nil {
		return "", errors.New("no configuration")
	}
	issuer, found := oauthServer(cfg.RemoteMCP, metadata(auth, "oauth"))
	if !found {
		return "", fmt.Errorf("account %s names an unknown OAuth server", auth.ID)
	}
	tokens, err := postToken(ctx, g.clientFor(ctx, auth), issuer.TokenURL, url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {refresh},
		"client_id": {metadata(auth, "client_id")}, "client_secret": {metadata(auth, "client_secret")},
	})
	if err != nil {
		if tokens.Error == "invalid_grant" {
			return "", fmt.Errorf("account %s was signed out by the provider; sign it in again with --mcp-login: %w", auth.ID, err)
		}
		return "", err
	}
	g.mu.Lock()
	g.tokens[auth.ID] = accessToken{refreshHash: hash, value: tokens.AccessToken, expires: time.Now().Add(time.Duration(tokens.ExpiresIn)*time.Second - expiryMargin)}
	g.mu.Unlock()
	return tokens.AccessToken, nil
}

func (g *Gateway) accounts(cfg *config.SDKConfig, principal string) []account {
	if cfg == nil || cfg.RemoteMCP == nil || g.manager == nil {
		return nil
	}
	var out []account
	for alias, allowed := range oauthcapabilities.ForPrincipal(cfg, principal) {
		binding := cfg.OAuthCapabilityAccounts[alias]
		if alias == "" || binding.Provider != Provider {
			continue
		}
		auth, found := g.manager.GetByID(binding.CredentialID)
		if found && oauthcapabilities.Matches(binding, auth) {
			out = append(out, account{alias: alias, auth: auth, allowed: allowed})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].alias < out[j].alias })
	return out
}

func serverCapability(name string) string { return "mcp." + name }

// allowsServer reports whether any upstream tool of the server is granted.
func (a account) allowsServer(name string) bool {
	whole := serverCapability(name)
	return slices.ContainsFunc(a.allowed, func(c string) bool { return c == whole || strings.HasPrefix(c, whole+"/") })
}

func (a account) allows(capability string) bool {
	if slices.Contains(a.allowed, capability) {
		return true
	}
	whole, _, exact := strings.Cut(capability, "/")
	return exact && slices.Contains(a.allowed, whole)
}

func slug(value string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' {
			return r
		}
		return '_'
	}, value)
}

// toolName carries the account alias readably. A name that had to be altered or cut gets a hash of the exact parts, so
// that two different tools can never share a name.
func toolName(alias, serverName, tool string) string {
	plain := alias + "__" + serverName + "_" + tool
	name := "mcp__cliproxy__" + slug(plain)
	if slug(plain) == plain && len(name) <= maxToolName && !strings.Contains(alias, "__") {
		return name
	}
	sum := sha256.Sum256([]byte(alias + "\x00" + serverName + "\x00" + tool))
	suffix := fmt.Sprintf("_%x", sum[:4])
	return name[:min(len(name), maxToolName-len(suffix))] + suffix
}

func newTarget(a account, s server, entry mcpgateway.Tool, upstream, capability string) target {
	name := upstream
	if name == "" {
		name = entry.Name
	}
	entry.Name = toolName(a.alias, s.name, name)
	entry.Description = fmt.Sprintf("Account %s (%s). %s", a.alias, s.name, entry.Description)
	return target{tool: entry, account: a, server: s, upstream: upstream, capability: capability}
}

func (g *Gateway) serverTools(ctx context.Context, a account, s server) ([]mcpgateway.Tool, error) {
	key := a.auth.ID + "\x00" + s.name + "\x00" + s.url
	g.mu.Lock()
	cached := g.catalogs[key]
	g.mu.Unlock()
	if time.Now().Before(cached.expires) {
		return cached.tools, cached.err
	}
	var tools []mcpgateway.Tool
	token, err := g.token(ctx, a.auth)
	if err == nil {
		var sess *session
		if sess, err = openSession(ctx, g.clientFor(ctx, a.auth), s.url, token); err == nil {
			tools, err = sess.tools(ctx)
		}
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	ttl := catalogTTL
	if err != nil {
		ttl = catalogRetryTTL
		log.Warnf("remote MCP: listing the %s tools of %s failed: %v", s.name, a.auth.ID, err)
	}
	g.mu.Lock()
	g.catalogs[key] = catalog{tools: tools, err: err, expires: time.Now().Add(ttl)}
	g.mu.Unlock()
	return tools, err
}

// targets lists the tools granted to the principal. Without listing, only the proxy's own tools are returned.
func (g *Gateway) targets(ctx context.Context, principal string) []target {
	cfg := g.config()
	accounts := g.accounts(cfg, principal)
	if len(accounts) == 0 {
		return nil
	}
	enabled := servers(cfg.RemoteMCP)
	results := make([][]target, len(accounts)*len(enabled))
	group, ctx := errgroup.WithContext(ctx)
	group.SetLimit(6)
	for i, a := range accounts {
		for j, s := range enabled {
			if !reaches(a.auth, s) {
				continue
			}
			slot := i*len(enabled) + j
			if s.name == gmailServer {
				results[slot] = attachmentTargets(a, s)
			}
			if !a.allowsServer(s.name) {
				continue
			}
			group.Go(func() error {
				// A failure is logged and cached by serverTools; the other servers are still offered.
				tools, _ := g.serverTools(ctx, a, s)
				for _, entry := range tools {
					capability := serverCapability(s.name) + "/" + entry.Name
					if entry.Name != "" && len(entry.InputSchema) != 0 && a.allows(capability) {
						results[slot] = append(results[slot], newTarget(a, s, entry, entry.Name, capability))
					}
				}
				return nil
			})
		}
	}
	_ = group.Wait()
	var out []target
	for _, tools := range results {
		out = append(out, tools...)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].tool.Name < out[j].tool.Name })
	return out
}

// current returns the account as it is now, provided the same credential and grant still hold.
func (g *Gateway) current(principal string, entry target) (account, bool) {
	cfg := g.config()
	for _, a := range g.accounts(cfg, principal) {
		if a.alias != entry.account.alias || a.auth.ID != entry.account.auth.ID || a.auth.RegistrationEpoch != entry.account.auth.RegistrationEpoch ||
			!a.allows(entry.capability) {
			continue
		}
		for _, s := range servers(cfg.RemoteMCP) {
			if s.name == entry.server.name && s.url == entry.server.url && reaches(a.auth, s) {
				return a, true
			}
		}
	}
	return account{}, false
}

func (g *Gateway) invoke(ctx context.Context, principal string, entry target, arguments map[string]json.RawMessage) (json.RawMessage, error) {
	a, ok := g.current(principal, entry)
	if !ok {
		return nil, errors.New("account is unavailable or access was revoked")
	}
	if entry.local != nil {
		return entry.local(ctx, g, a, arguments)
	}
	token, err := g.token(ctx, a.auth)
	if err != nil {
		return nil, err
	}
	sess, err := openSession(ctx, g.clientFor(ctx, a.auth), entry.server.url, token)
	if err != nil {
		return nil, err
	}
	if _, ok = g.current(principal, entry); !ok {
		return nil, errors.New("account is unavailable or access was revoked")
	}
	return sess.call(ctx, entry.upstream, arguments)
}

// BindTools returns the granted tools for a native tool loop, with each tool's account alias.
func (g *Gateway) BindTools(ctx context.Context, principal string) ([]mcpgateway.BoundTool, map[string]string) {
	var tools []mcpgateway.BoundTool
	aliases := make(map[string]string)
	for _, entry := range g.targets(ctx, principal) {
		aliases[entry.tool.Name] = entry.account.alias
		tools = append(tools, mcpgateway.BoundTool{
			Tool: entry.tool,
			Authorized: func() bool {
				_, ok := g.current(principal, entry)
				return ok
			},
			Call: func(callCtx context.Context, args map[string]json.RawMessage) (json.RawMessage, error) {
				return g.invoke(callCtx, principal, entry, args)
			},
		})
	}
	return tools, aliases
}

// ServeClient handles the MCP endpoint for a client authenticated by the server's native access middleware.
func (g *Gateway) ServeClient(w http.ResponseWriter, r *http.Request, principal string) {
	if len(g.accounts(g.config(), principal)) == 0 {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	mcpgateway.Serve(w, r, "cliproxy-remote-mcp", func(ctx context.Context) []mcpgateway.Tool {
		tools := make([]mcpgateway.Tool, 0)
		for _, entry := range g.targets(ctx, principal) {
			tools = append(tools, entry.tool)
		}
		return tools
	}, func(ctx context.Context, name string, args map[string]json.RawMessage) (json.RawMessage, error) {
		for _, entry := range g.targets(ctx, principal) {
			if entry.tool.Name == name {
				return g.invoke(ctx, principal, entry, args)
			}
		}
		return nil, mcpgateway.ErrUnknownTool
	})
}
