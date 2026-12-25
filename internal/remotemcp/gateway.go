package remotemcp

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/mcpgateway"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/oauthcapabilities"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor/helps"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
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

var errSignedOut = errors.New("the provider signed it out; sign it in again")

type accessToken struct {
	refreshHash [32]byte
	value       string
	expires     time.Time
}

type catalog struct {
	tools   []mcpgateway.Tool
	expires time.Time
}

type account struct {
	alias   string
	auth    *coreauth.Auth
	allowed []string
}

// target is one exposed tool. It is listed once however many accounts are granted it, and each call names the account.
type target struct {
	tool   mcpgateway.Tool
	server server
	// upstream is the server's own name for the tool, empty for a tool the proxy provides itself.
	upstream   string
	capability string
	// needs are the OAuth scopes the tool cannot work without.
	needs []string
	local func(context.Context, *Gateway, account, map[string]json.RawMessage) (json.RawMessage, error)
	// accounts are those granted this tool, in alias order.
	accounts []account
	// accountArg is the argument that selects one of them.
	accountArg string
	// listing marks the tool that reports the client's accounts, which acts on none of them.
	listing bool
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
	// inflight holds when each running tool listing started, and listing counts them.
	inflight map[string]time.Time
	listing  sync.WaitGroup
	// refreshing serialises token refreshes per account, so that a replaced refresh token is never used again.
	refreshing map[string]*sync.Mutex
}

// New returns a gateway over the stored accounts.
func New(manager *coreauth.Manager, currentConfig func() *config.SDKConfig) *Gateway {
	return &Gateway{
		manager: manager, config: currentConfig, gmailAPI: "https://gmail.googleapis.com",
		client: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		tokens: make(map[string]accessToken), catalogs: make(map[string]catalog),
		inflight: make(map[string]time.Time), refreshing: make(map[string]*sync.Mutex),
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

// missingScopes returns those of the scopes the account did not consent to. Users may untick scopes at consent.
func missingScopes(auth *coreauth.Auth, needs []string) []string {
	granted := grantedScopes(auth)
	var out []string
	for _, scope := range needs {
		if !slices.Contains(granted, scope) {
			out = append(out, scope)
		}
	}
	return out
}

// holds reports whether the account signed in to the authorization server and consented to every one of the scopes.
func holds(auth *coreauth.Auth, oauth string, needs []string) bool {
	return metadata(auth, "oauth") == oauth && len(missingScopes(auth, needs)) == 0
}

// covers reports whether the account can be offered the server's own tools. All its scopes are needed, because the servers
// share scopes, so any one of them would offer servers that were never consented to.
func covers(auth *coreauth.Auth, s server) bool { return holds(auth, s.oauth, s.scopes) }

func (g *Gateway) token(ctx context.Context, auth *coreauth.Auth) (string, error) {
	g.mu.Lock()
	lock := g.refreshing[auth.ID]
	if lock == nil {
		lock = &sync.Mutex{}
		g.refreshing[auth.ID] = lock
	}
	g.mu.Unlock()
	lock.Lock()
	defer lock.Unlock()
	if g.manager != nil {
		if latest, found := g.manager.GetByID(auth.ID); found {
			auth = latest
		}
	}
	// A refresh may replace the token, so it is finished and stored even if the request is cancelled.
	ctx = context.WithoutCancel(ctx)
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
			return "", fmt.Errorf("account %s: %w with --mcp-login: %w", auth.ID, errSignedOut, err)
		}
		return "", err
	}
	if tokens.RefreshToken != "" && tokens.RefreshToken != refresh {
		if err = g.keepRefreshToken(ctx, auth, tokens.RefreshToken); err != nil {
			return "", fmt.Errorf("account %s: store the replaced refresh token: %w", auth.ID, err)
		}
		hash = sha256.Sum256([]byte(tokens.RefreshToken))
	}
	g.mu.Lock()
	g.tokens[auth.ID] = accessToken{refreshHash: hash, value: tokens.AccessToken, expires: time.Now().Add(time.Duration(tokens.ExpiresIn)*time.Second - expiryMargin)}
	g.mu.Unlock()
	return tokens.AccessToken, nil
}

// keepRefreshToken stores a replacement refresh token. Without a manager the caller's record takes it, to be saved there.
func (g *Gateway) keepRefreshToken(ctx context.Context, auth *coreauth.Auth, refresh string) error {
	if g.manager != nil {
		_, stored, err := g.manager.Modify(ctx, auth.ID, 0, func(latest *coreauth.Auth) error {
			latest.Metadata["refresh_token"] = refresh
			return nil
		})
		if stored || err != nil {
			return err
		}
	}
	auth.Metadata["refresh_token"] = refresh
	return nil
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

// toolName names a tool once for all accounts. A name that had to be altered or cut, or whose server name could be read
// as part of the tool name, gets a hash of the exact parts, so that two different tools can never share a name.
func toolName(serverName, tool string) string {
	plain := serverName + "_" + tool
	name := "mcp__cliproxy__" + slug(plain)
	if slug(plain) == plain && len(name) <= maxToolName && !strings.Contains(serverName, "_") {
		return name
	}
	sum := sha256.Sum256([]byte(serverName + "\x00" + tool))
	suffix := fmt.Sprintf("_%x", sum[:4])
	return name[:min(len(name), maxToolName-len(suffix))] + suffix
}

// finish names the tool and adds the account argument to its schema. The argument is required when there is more than one
// account, so that no call, and above all no write, falls to a default.
func (t *target) finish() error {
	var aliases []string
	for _, a := range t.accounts {
		aliases = append(aliases, a.alias)
	}
	schema := ojson.NewDoc(t.tool.InputSchema)
	t.accountArg = "account"
	// A tool with an argument of its own by that name keeps it.
	if schema.Get("properties.account").Exists() {
		t.accountArg = "proxy_account"
	}
	if err := schema.Set("properties."+t.accountArg, map[string]any{"type": "string", "enum": aliases, "description": "The signed-in account to act on."}); err != nil {
		return err
	}
	if len(aliases) > 1 {
		required := []string{}
		for _, name := range schema.Get("required").Array() {
			required = append(required, name.String())
		}
		if err := schema.Set("required", append(required, t.accountArg)); err != nil {
			return err
		}
	}
	name := t.upstream
	if name == "" {
		name = t.tool.Name
	}
	t.tool.Name = toolName(t.server.name, name)
	t.tool.Description = fmt.Sprintf("%s, accounts: %s. %s", t.server.name, strings.Join(aliases, ", "), t.tool.Description)
	t.tool.InputSchema = json.RawMessage(schema.Bytes())
	return nil
}

// serverTools returns the cached tools of a server without waiting for it. Servers are listed in the background, because this runs on the request path and no timeout may be put on a connected upstream: an unanswering server must only cost its own tools. A stale list is served while it is refreshed.
func (g *Gateway) serverTools(ctx context.Context, a account, s server) []mcpgateway.Tool {
	key := a.auth.ID + "\x00" + s.name + "\x00" + s.url
	g.mu.Lock()
	defer g.mu.Unlock()
	cached := g.catalogs[key]
	if time.Now().Before(cached.expires) {
		return cached.tools
	}
	// A listing that outlived the catalogue is given up on, not cancelled, and another is started.
	if started, running := g.inflight[key]; !running || time.Since(started) > catalogTTL {
		g.inflight[key] = time.Now()
		g.listing.Add(1)
		go g.list(context.WithoutCancel(ctx), key, a, s)
	}
	return cached.tools
}

func (g *Gateway) list(ctx context.Context, key string, a account, s server) {
	defer g.listing.Done()
	var tools []mcpgateway.Tool
	token, err := g.token(ctx, a.auth)
	if err == nil {
		var sess *session
		if sess, err = openSession(ctx, g.clientFor(ctx, a.auth), s.url, token); err == nil {
			tools, err = sess.tools(ctx)
		}
	}
	ttl := catalogTTL
	if err != nil {
		ttl = catalogRetryTTL
		log.Warnf("remote MCP: listing the %s tools of %s failed: %v", s.name, a.auth.ID, err)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.catalogs[key] = catalog{tools: tools, expires: time.Now().Add(ttl)}
	delete(g.inflight, key)
}

// targets lists the tools granted to the principal. Without listing, only the proxy's own tools are returned.
func (g *Gateway) targets(ctx context.Context, principal string) []target {
	cfg := g.config()
	if len(grantedAccounts(cfg, principal)) == 0 {
		return nil
	}
	accounts := g.accounts(cfg, principal)
	enabled := servers(cfg.RemoteMCP)
	results := make([][]target, len(accounts)*len(enabled))
	for i, a := range accounts {
		for j, s := range enabled {
			if metadata(a.auth, "oauth") != s.oauth {
				continue
			}
			slot := i*len(enabled) + j
			if s.name == gmailServer {
				results[slot] = attachmentTargets(a, s)
			}
			if !a.allowsServer(s.name) || !covers(a.auth, s) {
				continue
			}
			for _, entry := range g.serverTools(ctx, a, s) {
				capability := serverCapability(s.name) + "/" + entry.Name
				if entry.Name != "" && len(entry.InputSchema) != 0 && a.allows(capability) {
					results[slot] = append(results[slot], target{tool: entry, server: s, upstream: entry.Name, capability: capability, needs: s.scopes, accounts: []account{a}})
				}
			}
		}
	}
	// The slots are in account order, so the first account's definition is used and the aliases stay sorted.
	var merged []target
	index := make(map[string]int)
	for _, tools := range results {
		for _, entry := range tools {
			key := entry.server.name + "\x00" + entry.capability + "\x00" + entry.tool.Name
			if i, found := index[key]; found {
				merged[i].accounts = append(merged[i].accounts, entry.accounts...)
				continue
			}
			index[key] = len(merged)
			merged = append(merged, entry)
		}
	}
	out := merged[:0]
	for _, entry := range merged {
		if err := entry.finish(); err != nil {
			log.Warnf("remote MCP: the %s tool %s has an unusable schema: %v", entry.server.name, entry.upstream, err)
			continue
		}
		out = append(out, entry)
	}
	out = append(out, listingTarget())
	sort.Slice(out, func(i, j int) bool { return out[i].tool.Name < out[j].tool.Name })
	return out
}

// current returns the account as it is now, provided the same credential and grant still hold.
func (g *Gateway) current(principal string, entry target, chosen account) (account, bool) {
	cfg := g.config()
	for _, a := range g.accounts(cfg, principal) {
		if a.alias != chosen.alias || a.auth.ID != chosen.auth.ID || a.auth.RegistrationEpoch != chosen.auth.RegistrationEpoch ||
			!a.allows(entry.capability) {
			continue
		}
		for _, s := range servers(cfg.RemoteMCP) {
			if s.name == entry.server.name && s.url == entry.server.url && holds(a.auth, s.oauth, entry.needs) {
				return a, true
			}
		}
	}
	return account{}, false
}

// choose takes the account argument out of the arguments and returns the granted account it names.
func (t target) choose(arguments map[string]json.RawMessage) (account, map[string]json.RawMessage, error) {
	rest := maps.Clone(arguments)
	raw, named := rest[t.accountArg]
	delete(rest, t.accountArg)
	if !named {
		if len(t.accounts) == 1 {
			return t.accounts[0], rest, nil
		}
		return account{}, nil, fmt.Errorf("the %s argument is required", t.accountArg)
	}
	var alias string
	if err := json.Unmarshal(raw, &alias); err == nil {
		for _, a := range t.accounts {
			if a.alias == alias {
				return a, rest, nil
			}
		}
	}
	return account{}, nil, fmt.Errorf("account %s is not granted this tool", raw)
}

func (g *Gateway) invoke(ctx context.Context, principal string, entry target, arguments map[string]json.RawMessage) (json.RawMessage, error) {
	if entry.listing {
		return g.listAccounts(ctx, principal)
	}
	chosen, arguments, err := entry.choose(arguments)
	if err != nil {
		return nil, err
	}
	a, ok := g.current(principal, entry, chosen)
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
	if _, ok = g.current(principal, entry, chosen); !ok {
		return nil, errors.New("account is unavailable or access was revoked")
	}
	return sess.call(ctx, entry.upstream, arguments)
}

// BindTools returns the granted tools for a native tool loop, with the account aliases each tool serves.
func (g *Gateway) BindTools(ctx context.Context, principal string) ([]mcpgateway.BoundTool, map[string][]string) {
	var tools []mcpgateway.BoundTool
	aliases := make(map[string][]string)
	for _, entry := range g.targets(ctx, principal) {
		for _, a := range entry.accounts {
			aliases[entry.tool.Name] = append(aliases[entry.tool.Name], a.alias)
		}
		tools = append(tools, mcpgateway.BoundTool{
			Tool: entry.tool,
			Authorized: func() bool {
				if entry.listing {
					return len(grantedAccounts(g.config(), principal)) > 0
				}
				return !slices.ContainsFunc(entry.accounts, func(a account) bool {
					_, ok := g.current(principal, entry, a)
					return !ok
				})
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
	if len(grantedAccounts(g.config(), principal)) == 0 {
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
