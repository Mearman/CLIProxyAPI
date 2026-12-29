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
	"golang.org/x/sync/singleflight"
)

const (
	// ClientPath is the MCP endpoint listing the tools granted to the calling client.
	ClientPath = "/remote/mcp"
	// maxToolName is the longest tool name the Messages API accepts.
	maxToolName = 64

	catalogTTL         = 5 * time.Minute
	catalogRetryTTL    = 30 * time.Second
	catalogRetryMaxTTL = 5 * time.Minute
	authFailureBaseTTL = 5 * time.Minute
	authFailureMaxTTL  = time.Hour
	// expiryMargin renews an access token before a request made with it could outlive it.
	expiryMargin = 5 * time.Minute
)

var errSignedOut = errors.New("the provider signed it out; sign it in again")

type accessToken struct {
	refreshHash [32]byte
	value       string
	expires     time.Time
}

type refreshResult struct {
	value     string
	fromCache bool
}

type catalog struct {
	tools       []mcpgateway.Tool
	refreshHash [32]byte
	expires     time.Time
	failures    int
	lastErr     string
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
	// inflight holds when each running tool listing started and listed closes when it ends. There is at most one per
	// server and account, so a server that never answers holds one goroutine and connection, not one per refresh.
	inflight map[string]time.Time
	listed   map[string]chan struct{}
	listing  sync.WaitGroup
	// firstListWait is how long after a first listing starts that requests still wait for it. It bounds our own wait
	// and leaves the upstream request running.
	firstListWait time.Duration
	// refreshes shares one token refresh per account among its callers.
	refreshes singleflight.Group
	now       func() time.Time
}

// New returns a gateway over the stored accounts.
func New(manager *coreauth.Manager, currentConfig func() *config.SDKConfig) *Gateway {
	return &Gateway{
		manager: manager, config: currentConfig, gmailAPI: "https://gmail.googleapis.com",
		client: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		tokens: make(map[string]accessToken), catalogs: make(map[string]catalog),
		inflight: make(map[string]time.Time), listed: make(map[string]chan struct{}),
		firstListWait: 5 * time.Second,
		now:           time.Now,
	}
}

func (g *Gateway) nowTime() time.Time {
	if g.now != nil {
		return g.now()
	}
	return time.Now()
}

func isUnauthorized(err error) bool {
	var se *statusError
	return errors.As(err, &se) && se.status == http.StatusUnauthorized
}

func isAuthFailure(err error) bool {
	if errors.Is(err, errSignedOut) {
		return true
	}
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
			return authFailureBaseTTL
		case 2:
			return 15 * time.Minute
		case 3:
			return 30 * time.Minute
		default:
			return authFailureMaxTTL
		}
	}
	shift := min(failures-1, 4)
	delay := catalogRetryTTL << shift
	if delay > catalogRetryMaxTTL {
		return catalogRetryMaxTTL
	}
	return delay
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

// latest returns the record as the manager now holds it.
func (g *Gateway) latest(auth *coreauth.Auth) *coreauth.Auth {
	if g.manager != nil {
		if current, found := g.manager.GetByID(auth.ID); found {
			return current
		}
	}
	return auth
}

func (g *Gateway) token(ctx context.Context, auth *coreauth.Auth) (string, error) {
	value, _, err := g.tokenWithSource(ctx, auth)
	return value, err
}

func (g *Gateway) tokenWithSource(ctx context.Context, auth *coreauth.Auth) (string, bool, error) {
	auth = g.latest(auth)
	hash := sha256.Sum256([]byte(metadata(auth, "refresh_token")))
	g.mu.Lock()
	cached := g.tokens[auth.ID]
	now := g.nowTime()
	g.mu.Unlock()
	if cached.value != "" && cached.refreshHash == hash && now.Before(cached.expires) {
		return cached.value, true, nil
	}
	// The other callers sharing this refresh must not lose it when this request is cancelled.
	detached := context.WithoutCancel(ctx)
	result := g.refreshes.DoChan(auth.ID+string(hash[:]), func() (any, error) {
		return g.refresh(detached, g.latest(auth))
	})
	select {
	case done := <-result:
		res, _ := done.Val.(refreshResult)
		return res.value, res.fromCache, done.Err
	case <-ctx.Done():
		return "", false, ctx.Err()
	}
}

func (g *Gateway) invalidateToken(authID, rejected string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if cached, ok := g.tokens[authID]; ok && cached.value == rejected {
		delete(g.tokens, authID)
	}
}

func (g *Gateway) refresh(ctx context.Context, auth *coreauth.Auth) (refreshResult, error) {
	refresh := metadata(auth, "refresh_token")
	if refresh == "" {
		return refreshResult{}, errors.New("account holds no refresh token; sign it in again with --mcp-login")
	}
	hash := sha256.Sum256([]byte(refresh))
	g.mu.Lock()
	cached := g.tokens[auth.ID]
	now := g.nowTime()
	g.mu.Unlock()
	if cached.value != "" && cached.refreshHash == hash && now.Before(cached.expires) {
		return refreshResult{value: cached.value, fromCache: true}, nil
	}
	cfg := g.config()
	if cfg == nil {
		return refreshResult{}, errors.New("no configuration")
	}
	issuer, found := oauthServer(cfg.RemoteMCP, metadata(auth, "oauth"))
	if !found {
		return refreshResult{}, fmt.Errorf("account %s names an unknown OAuth server", auth.ID)
	}
	tokens, err := postToken(ctx, g.clientFor(ctx, auth), issuer.TokenURL, url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {refresh},
		"client_id": {metadata(auth, "client_id")}, "client_secret": {metadata(auth, "client_secret")},
	})
	if err != nil {
		if tokens.Error == "invalid_grant" {
			return refreshResult{}, fmt.Errorf("account %s: %w with --mcp-login: %w", auth.ID, errSignedOut, err)
		}
		return refreshResult{}, err
	}
	// Keeping a replaced token safe against failed saves and sign-ins by other processes is not supported, so a
	// provider that replaces it is refused plainly rather than failing later. Google does not replace it.
	if tokens.RefreshToken != "" && tokens.RefreshToken != refresh {
		return refreshResult{}, fmt.Errorf("account %s: the authorization server replaced the refresh token, which is not supported", auth.ID)
	}
	g.mu.Lock()
	g.tokens[auth.ID] = accessToken{refreshHash: hash, value: tokens.AccessToken, expires: g.nowTime().Add(time.Duration(tokens.ExpiresIn)*time.Second - expiryMargin)}
	g.mu.Unlock()
	return refreshResult{value: tokens.AccessToken, fromCache: false}, nil
}

func (g *Gateway) accounts(cfg *config.SDKConfig, principal string) []account {
	if cfg == nil || cfg.RemoteMCP == nil || g.manager == nil {
		return nil
	}
	var out []account
	for alias, entry := range g.grants(cfg, principal) {
		auth, found := g.manager.GetByID(entry.binding.CredentialID)
		if found && oauthcapabilities.Matches(entry.binding, auth) {
			out = append(out, account{alias: alias, auth: auth, allowed: entry.allowed})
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

// startListing returns the key of a server's catalogue, listing it in the background if it is out of date. Listing runs
// off the request path because no timeout may be put on a connected upstream: a server that never answers must only cost
// its own tools.
func (g *Gateway) startListing(ctx context.Context, a account, s server) string {
	auth := g.latest(a.auth)
	refreshHash := sha256.Sum256([]byte(metadata(auth, "refresh_token")))
	key := auth.ID + "\x00" + s.name + "\x00" + s.url
	now := g.nowTime()
	g.mu.Lock()
	defer g.mu.Unlock()
	entry, known := g.catalogs[key]
	stale := !known || entry.refreshHash != refreshHash || !now.Before(entry.expires)
	if _, running := g.inflight[key]; !running && stale {
		g.inflight[key] = now
		g.listed[key] = make(chan struct{})
		g.listing.Add(1)
		go g.list(context.WithoutCancel(ctx), key, account{alias: a.alias, auth: auth, allowed: a.allowed}, s, refreshHash)
	}
	return key
}

// serverTools returns the last good list. A server never listed yet is waited for until firstListWait after its listing
// started, so that the first request after a restart has its tools and a hung server delays no later one.
func (g *Gateway) serverTools(ctx context.Context, key string) []mcpgateway.Tool {
	g.mu.Lock()
	_, known := g.catalogs[key]
	started, running := g.inflight[key]
	done := g.listed[key]
	g.mu.Unlock()
	if !known && running {
		remaining := started.Add(g.firstListWait).Sub(g.nowTime())
		if remaining > 0 {
			timer := time.NewTimer(remaining)
			defer timer.Stop()
			select {
			case <-done:
			case <-timer.C:
			case <-ctx.Done():
			}
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.catalogs[key].tools
}

func (g *Gateway) fetchServerTools(ctx context.Context, auth *coreauth.Auth, serverURL, token string) ([]mcpgateway.Tool, error) {
	sess, err := openSession(ctx, g.clientFor(ctx, auth), serverURL, token)
	if err != nil {
		return nil, err
	}
	return sess.tools(ctx)
}

func (g *Gateway) list(ctx context.Context, key string, a account, s server, refreshHash [32]byte) {
	defer g.listing.Done()
	var tools []mcpgateway.Tool
	token, fromCache, err := g.tokenWithSource(ctx, a.auth)
	if err == nil {
		tools, err = g.fetchServerTools(ctx, a.auth, s.url, token)
		if err != nil && isUnauthorized(err) && fromCache {
			g.invalidateToken(a.auth.ID, token)
			freshToken, _, errRefresh := g.tokenWithSource(ctx, a.auth)
			if errRefresh != nil {
				err = errRefresh
			} else if freshToken != token {
				tools, err = g.fetchServerTools(ctx, a.auth, s.url, freshToken)
			}
		}
	}

	g.mu.Lock()
	prev, existed := g.catalogs[key]
	now := g.nowTime()
	ttl := catalogTTL
	errText := ""
	failures := 0
	var logWarn bool
	if err != nil {
		errText = err.Error()
		if existed && prev.refreshHash == refreshHash {
			failures = prev.failures + 1
		} else {
			failures = 1
		}
		logWarn = failures == 1 || errText != prev.lastErr
		// Histories refer to these tools, so a failure keeps the last good list.
		ttl, tools = failureBackoff(err, failures), prev.tools
	}
	g.catalogs[key] = catalog{
		tools:       tools,
		refreshHash: refreshHash,
		expires:     now.Add(ttl),
		failures:    failures,
		lastErr:     errText,
	}
	g.mu.Unlock()

	if err != nil {
		// Emit before closing listed so cold waiters observe the warning immediately.
		if logWarn {
			log.Warnf("remote MCP: listing the %s tools of %s failed: %v", s.name, a.auth.ID, err)
		} else {
			log.Debugf("remote MCP: listing the %s tools of %s failed: %v", s.name, a.auth.ID, err)
		}
	}

	g.mu.Lock()
	close(g.listed[key])
	delete(g.listed, key)
	delete(g.inflight, key)
	g.mu.Unlock()
}

// forgetEmptyCatalogs makes servers with no tools cold again, so that they are listed anew and waited for.
func (g *Gateway) forgetEmptyCatalogs() {
	g.mu.Lock()
	defer g.mu.Unlock()
	maps.DeleteFunc(g.catalogs, func(_ string, c catalog) bool { return len(c.tools) == 0 })
}

// targets lists the tools granted to the principal. Without listing, only the proxy's own tools are returned.
func (g *Gateway) targets(ctx context.Context, principal string) []target {
	cfg := g.config()
	if len(g.grants(cfg, principal)) == 0 {
		return nil
	}
	accounts := g.accounts(cfg, principal)
	enabled := servers(cfg.RemoteMCP)
	results := make([][]target, len(accounts)*len(enabled))
	// Every listing is started before any is waited for, so that the waits overlap.
	keys := make([]string, len(results))
	for i, a := range accounts {
		for j, s := range enabled {
			if metadata(a.auth, "oauth") == s.oauth && a.allowsServer(s.name) && covers(a.auth, s) {
				keys[i*len(enabled)+j] = g.startListing(ctx, a, s)
			}
		}
	}
	for i, a := range accounts {
		for j, s := range enabled {
			if metadata(a.auth, "oauth") != s.oauth {
				continue
			}
			slot := i*len(enabled) + j
			if s.name == gmailServer {
				results[slot] = attachmentTargets(a, s)
			}
			if keys[slot] == "" {
				continue
			}
			for _, entry := range g.serverTools(ctx, keys[slot]) {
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
				// A shared tool is read-only only if every account's definition declares it so.
				if mcpgateway.IsReadOnly(merged[i].tool) && !mcpgateway.IsReadOnly(entry.tool) {
					merged[i].tool.Annotations = nil
				}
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
	for attempt := range 2 {
		token, fromCache, errToken := g.tokenWithSource(ctx, a.auth)
		if errToken != nil {
			return nil, errToken
		}
		sess, errOpen := openSession(ctx, g.clientFor(ctx, a.auth), entry.server.url, token)
		if errOpen != nil {
			if attempt == 0 && fromCache && isUnauthorized(errOpen) {
				g.invalidateToken(a.auth.ID, token)
				continue
			}
			return nil, errOpen
		}
		if _, ok = g.current(principal, entry, chosen); !ok {
			return nil, errors.New("account is unavailable or access was revoked")
		}
		raw, errCall := sess.call(ctx, entry.upstream, arguments)
		if attempt == 0 && fromCache && isUnauthorized(errCall) {
			g.invalidateToken(a.auth.ID, token)
			continue
		}
		return raw, errCall
	}
	return nil, errors.New("account authorization failed")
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
					return len(g.grants(g.config(), principal)) > 0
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
	cfg := g.config()
	if len(g.grants(cfg, principal)) == 0 {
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
		// An unknown name may belong to a server whose listing failed, so that is tried once more.
		for attempt := range 2 {
			if attempt > 0 {
				g.forgetEmptyCatalogs()
			}
			for _, entry := range g.targets(ctx, principal) {
				if entry.tool.Name == name {
					if err := mcpgateway.CheckDirectToolCall(ctx, cfg.ConnectorCallGate, principal, entry.tool, args); err != nil {
						return nil, err
					}
					return g.invoke(ctx, principal, entry, args)
				}
			}
		}
		return nil, mcpgateway.ErrUnknownTool
	})
}
