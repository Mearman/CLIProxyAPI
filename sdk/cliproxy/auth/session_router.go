package auth

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/MoeForge/moego/regexp"
	log "github.com/sirupsen/logrus"

	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	cliproxysession "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/session"
)

// SessionRouteDwell is the number of consecutive tool calls that touch another repository after which a session's inferred repository moves to it. A session that edits two repositories alternately therefore stays where it was, rather than switching login with every call.
const SessionRouteDwell = 3

// SessionRoutingFormat is the version of the routing table format this build reads. A table with any other version is rejected.
const SessionRoutingFormat = 1

// SessionRouteSourceBinding is the SessionRoute.Source of a route that comes from a manual binding rather than a rule.
const SessionRouteSourceBinding = "binding"

// sessionRouteMemory is how long a session is remembered for counting after its last request; it matches the default session-affinity TTL. A session idle for longer is counted again when it returns.
const sessionRouteMemory = time.Hour

// SessionRouteTarget is what a rule or binding prefers: at most one login, named by auth ID or by Claude account UUID, and optionally a model that replaces the one the request asked for.
type SessionRouteTarget struct {
	AuthID      string `json:"auth_id,omitempty"`
	AccountUUID string `json:"account_uuid,omitempty"`
	Model       string `json:"model,omitempty"`
}

// SessionRoutingRule routes every session whose work is inferred to be under PathPrefix, an absolute directory matched by whole path components.
type SessionRoutingRule struct {
	PathPrefix  string `json:"path_prefix"`
	AuthID      string `json:"auth_id,omitempty"`
	AccountUUID string `json:"account_uuid,omitempty"`
	Model       string `json:"model,omitempty"`
}

// SessionBinding routes one session, named by its x-claude-code-session-id, whatever repository it works in.
type SessionBinding struct {
	SessionID   string `json:"session_id"`
	AuthID      string `json:"auth_id,omitempty"`
	AccountUUID string `json:"account_uuid,omitempty"`
	Model       string `json:"model,omitempty"`
}

// SessionRoutingTable is the routing object kept in the shared store.
type SessionRoutingTable struct {
	Version  int                  `json:"version"`
	Rules    []SessionRoutingRule `json:"rules,omitempty"`
	Bindings []SessionBinding     `json:"bindings,omitempty"`
}

// SessionRoute is the routing decision for one request: the target and where it came from, the rule's path prefix or SessionRouteSourceBinding.
type SessionRoute struct {
	Target SessionRouteTarget
	Source string
}

// SessionRouteOutcome is what happened to a request's routing, counted per session.
type SessionRouteOutcome int

const (
	// SessionRouteRouted means a rule or binding chose the login, or a model-only rule matched.
	SessionRouteRouted SessionRouteOutcome = iota
	// SessionRouteUnrouted means no rule or binding matched, so the existing selection chose the login.
	SessionRouteUnrouted
	// SessionRouteUnserved means a rule or binding matched but no login it prefers could serve the request, so the existing selection chose the login.
	SessionRouteUnserved
	sessionRouteOutcomes
)

// SessionRouteCounts is the number of distinct sessions that had each outcome since the router started. A session counts once per outcome, so one session can appear under more than one.
type SessionRouteCounts struct {
	Routed   int64
	Unrouted int64
	Unserved int64
}

// SessionRouterProvider is implemented by a token store that offers a session router to the service.
type SessionRouterProvider interface {
	SessionRouter() *SessionRouter
}

// ParseSessionRoutingTable decodes and validates a routing table. Unknown fields, any other version, and any invalid rule or binding reject the whole table, with an error naming the first bad entry; path prefixes are returned cleaned.
func ParseSessionRoutingTable(data []byte) (SessionRoutingTable, error) {
	var table SessionRoutingTable
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&table); err != nil {
		return SessionRoutingTable{}, fmt.Errorf("decode routing table: %w", err)
	}
	if table.Version != SessionRoutingFormat {
		return SessionRoutingTable{}, fmt.Errorf("routing table version %d, this build reads version %d", table.Version, SessionRoutingFormat)
	}
	prefixes := make(map[string]int, len(table.Rules))
	for i := range table.Rules {
		rule := &table.Rules[i]
		raw := strings.TrimSpace(rule.PathPrefix)
		if !path.IsAbs(raw) {
			return SessionRoutingTable{}, fmt.Errorf("rules[%d]: path_prefix %q is not an absolute path", i, rule.PathPrefix)
		}
		cleaned := path.Clean(raw)
		if cleaned != strings.TrimSuffix(raw, "/") && cleaned != raw {
			return SessionRoutingTable{}, fmt.Errorf("rules[%d]: path_prefix %q is not a clean path (want %q)", i, rule.PathPrefix, cleaned)
		}
		if previous, seen := prefixes[cleaned]; seen {
			return SessionRoutingTable{}, fmt.Errorf("rules[%d]: path_prefix %q repeats rules[%d]", i, cleaned, previous)
		}
		prefixes[cleaned] = i
		rule.PathPrefix = cleaned
		if err := validateSessionRouteTarget(rule.target()); err != nil {
			return SessionRoutingTable{}, fmt.Errorf("rules[%d]: %w", i, err)
		}
	}
	sessions := make(map[string]int, len(table.Bindings))
	for i := range table.Bindings {
		binding := &table.Bindings[i]
		binding.SessionID = strings.TrimSpace(binding.SessionID)
		if binding.SessionID == "" {
			return SessionRoutingTable{}, fmt.Errorf("bindings[%d]: session_id is required", i)
		}
		if previous, seen := sessions[binding.SessionID]; seen {
			return SessionRoutingTable{}, fmt.Errorf("bindings[%d]: session_id %q repeats bindings[%d]", i, binding.SessionID, previous)
		}
		sessions[binding.SessionID] = i
		if err := validateSessionRouteTarget(binding.target()); err != nil {
			return SessionRoutingTable{}, fmt.Errorf("bindings[%d]: %w", i, err)
		}
	}
	return table, nil
}

func (r SessionRoutingRule) target() SessionRouteTarget {
	return SessionRouteTarget{AuthID: strings.TrimSpace(r.AuthID), AccountUUID: strings.TrimSpace(r.AccountUUID), Model: strings.TrimSpace(r.Model)}
}

func (b SessionBinding) target() SessionRouteTarget {
	return SessionRouteTarget{AuthID: strings.TrimSpace(b.AuthID), AccountUUID: strings.TrimSpace(b.AccountUUID), Model: strings.TrimSpace(b.Model)}
}

func validateSessionRouteTarget(target SessionRouteTarget) error {
	if target.AuthID != "" && target.AccountUUID != "" {
		return errors.New("auth_id and account_uuid both name a login; give one")
	}
	if target.AuthID == "" && target.AccountUUID == "" && target.Model == "" {
		return errors.New("needs auth_id, account_uuid or model")
	}
	return nil
}

// compiledSessionRoutes is a validated table ready for lookups.
type compiledSessionRoutes struct {
	rules    []SessionRoutingRule
	targets  []SessionRouteTarget
	bindings map[string]SessionRouteTarget
}

// SessionRouter chooses a login, and optionally a model, for each Claude Code session from a routing table: a manual binding for the session's ID wins, otherwise the rule whose path prefix covers the repository the session is inferred to work in. Inference reads only the request, so every instance reaches the same answer for the same request without sharing per-session state.
//
// The repository is inferred from the paths in the request's tool calls, oldest first: the directory a Bash command changes into with an absolute cd, and the file_path of Write, Edit and MultiEdit (notebook_path of NotebookEdit). The launch directory in the system prompt seeds it. Reads do not count as work. The inferred rule moves only after SessionRouteDwell consecutive touches of another rule, or of paths outside every rule, which ends the route.
type SessionRouter struct {
	routes atomic.Pointer[compiledSessionRoutes]
	now    func() time.Time

	mu        sync.Mutex
	sessions  map[string]*sessionRouteRecord
	counts    [sessionRouteOutcomes]int64
	lastPrune time.Time
}

type sessionRouteRecord struct {
	seen     [sessionRouteOutcomes]bool
	lastSeen time.Time
}

// NewSessionRouter returns a router with no table, which routes nothing. now supplies the clock used to forget idle sessions.
func NewSessionRouter(now func() time.Time) *SessionRouter {
	return &SessionRouter{now: now, sessions: map[string]*sessionRouteRecord{}}
}

// SetTable replaces the routing table. The table must come from ParseSessionRoutingTable.
func (r *SessionRouter) SetTable(table SessionRoutingTable) {
	compiled := &compiledSessionRoutes{bindings: make(map[string]SessionRouteTarget, len(table.Bindings))}
	for _, rule := range table.Rules {
		compiled.rules = append(compiled.rules, rule)
		compiled.targets = append(compiled.targets, rule.target())
	}
	for _, binding := range table.Bindings {
		compiled.bindings[binding.SessionID] = binding.target()
	}
	r.routes.Store(compiled)
}

// Route returns the route for a request of sessionID with body payload, or false when no binding or rule applies. It records nothing; see Note.
func (r *SessionRouter) Route(sessionID string, payload []byte) (SessionRoute, bool) {
	if r == nil || sessionID == "" {
		return SessionRoute{}, false
	}
	routes := r.routes.Load()
	if routes == nil {
		return SessionRoute{}, false
	}
	if target, ok := routes.bindings[sessionID]; ok {
		return SessionRoute{Target: target, Source: SessionRouteSourceBinding}, true
	}
	if len(routes.rules) == 0 {
		return SessionRoute{}, false
	}
	index := inferSessionRule(routes.rules, payload)
	if index < 0 {
		return SessionRoute{}, false
	}
	return SessionRoute{Target: routes.targets[index], Source: routes.rules[index].PathPrefix}, true
}

// Note counts outcome for sessionID, once per session and outcome while the session stays within sessionRouteMemory of its last request.
func (r *SessionRouter) Note(sessionID string, outcome SessionRouteOutcome) {
	if r == nil || sessionID == "" || outcome < 0 || outcome >= sessionRouteOutcomes {
		return
	}
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if now.Sub(r.lastPrune) >= time.Minute {
		for id, record := range r.sessions {
			if now.Sub(record.lastSeen) > sessionRouteMemory {
				delete(r.sessions, id)
			}
		}
		r.lastPrune = now
	}
	record := r.sessions[sessionID]
	if record == nil || now.Sub(record.lastSeen) > sessionRouteMemory {
		record = &sessionRouteRecord{}
		r.sessions[sessionID] = record
	}
	record.lastSeen = now
	if !record.seen[outcome] {
		record.seen[outcome] = true
		r.counts[outcome]++
	}
}

// Counts returns the session counts since the router started.
func (r *SessionRouter) Counts() SessionRouteCounts {
	if r == nil {
		return SessionRouteCounts{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return SessionRouteCounts{Routed: r.counts[SessionRouteRouted], Unrouted: r.counts[SessionRouteUnrouted], Unserved: r.counts[SessionRouteUnserved]}
}

func (r *SessionRouter) rememberedSessions() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.sessions)
}

// noSessionRule classifies a path outside every rule.
const noSessionRule = -1

// launchDirectoryPattern matches the launch directory line Claude Code writes into its environment block, bare or as a list item.
var launchDirectoryPattern = regexp.MustCompile(`(?m)^[ \t]*(?:-[ \t]+)?Primary working directory: (/[^\n]*?)\s*$`)

// absoluteCdPattern matches a cd into an absolute path at the start of a shell command or after a separator, with the path bare or quoted.
var absoluteCdPattern = regexp.MustCompile(`(?:^|[;&|(\n]|\s)cd\s+(?:"(/[^"]*)"|'(/[^']*)'|(/[^\s;&|)]*))`)

// inferSessionRule applies the dwell rule to the touches in payload and returns the index of the rule the session is bound to, or noSessionRule.
func inferSessionRule(rules []SessionRoutingRule, payload []byte) int {
	return inferSessionTarget(payload, func(p string) int { return matchSessionRule(rules, p) }, noSessionRule)
}

func inferSessionTarget[T comparable](payload []byte, match func(string) T, empty T) T {
	bound, haveBound := empty, false
	streakRule, streak := empty, 0
	touch := func(p string) {
		rule := match(p)
		switch {
		case !haveBound:
			bound, haveBound = rule, true
		case rule == bound:
			streak = 0
		default:
			if rule != streakRule {
				streakRule, streak = rule, 0
			}
			streak++
			if streak >= SessionRouteDwell {
				bound, streak = rule, 0
			}
		}
	}
	if dir := launchDirectory(payload); dir != "" {
		touch(dir)
	}
	ojson.GetBytesNoCopy(payload, "messages").ForEach(func(_, message ojson.Result) bool {
		if message.Get("role").String() != "assistant" {
			return true
		}
		message.Get("content").ForEach(func(_, block ojson.Result) bool {
			if block.Get("type").String() == "tool_use" {
				if p := toolUsePath(block.Get("name").String(), block.Get("input")); p != "" {
					touch(p)
				}
			}
			return true
		})
		return true
	})
	return bound
}

// launchDirectory returns the launch directory Claude Code reports. Older versions put the line in the system prompt, newer ones in a system-reminder of the first user message or in a system-role message; only those places are read, since a user or tool-result message could quote the line from a file.
func launchDirectory(payload []byte) string {
	var texts []string
	collect := func(content ojson.Result) {
		if content.IsArray() {
			content.ForEach(func(_, block ojson.Result) bool {
				texts = append(texts, block.Get("text").String())
				return true
			})
			return
		}
		texts = append(texts, content.String())
	}
	collect(ojson.GetBytesNoCopy(payload, "system"))
	messages := ojson.GetBytesNoCopy(payload, "messages")
	if first := messages.Get("0"); first.Get("role").String() == "user" {
		collect(first.Get("content"))
	}
	messages.ForEach(func(_, message ojson.Result) bool {
		if message.Get("role").String() == "system" {
			collect(message.Get("content"))
		}
		return true
	})
	for _, text := range texts {
		if match := launchDirectoryPattern.FindStringSubmatch(text); match != nil {
			return match[1]
		}
	}
	return ""
}

// toolUsePath returns the absolute path a tool call works in, or "" when it names none.
func toolUsePath(name string, input ojson.Result) string {
	var p string
	switch name {
	case "Bash":
		matches := absoluteCdPattern.FindAllStringSubmatch(input.Get("command").String(), -1)
		if len(matches) == 0 {
			return ""
		}
		last := matches[len(matches)-1]
		p = last[1] + last[2] + last[3]
	case "Write", "Edit", "MultiEdit":
		p = input.Get("file_path").String()
	case "NotebookEdit":
		p = input.Get("notebook_path").String()
	}
	if !path.IsAbs(p) {
		return ""
	}
	return path.Clean(p)
}

// matchSessionRule returns the index of the rule with the longest path prefix covering p by whole components, or noSessionRule.
func matchSessionRule(rules []SessionRoutingRule, p string) int {
	best, bestLen := noSessionRule, -1
	for i, rule := range rules {
		prefix := rule.PathPrefix
		covers := p == prefix || prefix == "/" || strings.HasPrefix(p, prefix+"/")
		if covers && len(prefix) > bestLen {
			best, bestLen = i, len(prefix)
		}
	}
	return best
}

// sessionRouterKey carries the manager's session router to the selector.
type sessionRouterKey struct{}

func withSessionRouter(ctx context.Context, router *SessionRouter) context.Context {
	if router == nil {
		return ctx
	}
	return context.WithValue(ctx, sessionRouterKey{}, router)
}

func sessionRouterFromContext(ctx context.Context) *SessionRouter {
	router, _ := ctx.Value(sessionRouterKey{}).(*SessionRouter)
	return router
}

// ClaudeCodeSessionID returns the session ID a Claude Code request carries in its x-claude-code-session-id header, or "".
func ClaudeCodeSessionID(headers http.Header) string {
	if headers == nil {
		return ""
	}
	return cliproxysession.NormalizeExplicitID(headers.Get("X-Claude-Code-Session-Id"))
}

// pickSessionRoute returns the login the session router prefers for this request, or nil to leave the choice to the existing selection, counting the outcome per session. available holds the eligible logins across priority tiers and candidates every login offered; an auth_id login that cannot serve gives way to the first available login of its account.
func pickSessionRoute(ctx context.Context, opts cliproxyexecutor.Options, candidates, available []*Auth, entry *log.Entry) *Auth {
	router := sessionRouterFromContext(ctx)
	sessionID := ClaudeCodeSessionID(opts.Headers)
	if router == nil || sessionID == "" {
		return nil
	}
	route, ok := router.Route(sessionID, opts.OriginalRequest)
	if !ok {
		router.Note(sessionID, SessionRouteUnrouted)
		return nil
	}
	target := route.Target
	if target.AuthID == "" && target.AccountUUID == "" {
		router.Note(sessionID, SessionRouteRouted)
		return nil
	}
	var chosen *Auth
	if target.AuthID != "" {
		for _, auth := range available {
			if auth != nil && auth.ID == target.AuthID {
				chosen = auth
				break
			}
		}
		if chosen == nil {
			chosen = firstAvailableAccountSibling(ctx, candidates, available, target.AuthID)
		}
	} else {
		for _, auth := range available {
			if auth == nil {
				continue
			}
			account, _ := auth.Metadata["account_uuid"].(string)
			if strings.EqualFold(strings.TrimSpace(account), target.AccountUUID) && (chosen == nil || accountLoginBefore(auth, chosen)) {
				chosen = auth
			}
		}
	}
	if chosen == nil {
		router.Note(sessionID, SessionRouteUnserved)
		entry.Warnf("session-routing: no login the route prefers can serve, using the existing selection | session=%s route=%s auth_id=%s account_uuid=%s", truncateSessionID(sessionID), route.Source, target.AuthID, target.AccountUUID)
		return nil
	}
	router.Note(sessionID, SessionRouteRouted)
	entry.Debugf("session-routing: routed | session=%s route=%s auth=%s", truncateSessionID(sessionID), route.Source, chosen.ID)
	return chosen
}
