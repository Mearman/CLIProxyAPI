package remotemcp

import (
	"context"
	"errors"
	"maps"
	"slices"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/mcpgateway"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/oauthcapabilities"
)

const listAccountsTool = "mcp__cliproxy__list_accounts"

// grantedAccounts returns the client's capabilities per remote MCP account alias, whether or not a login matches it.
func grantedAccounts(cfg *config.SDKConfig, principal string) map[string][]string {
	if cfg == nil || cfg.RemoteMCP == nil {
		return nil
	}
	grants := oauthcapabilities.ForPrincipal(cfg, principal)
	maps.DeleteFunc(grants, func(alias string, allowed []string) bool {
		return alias == "" || len(allowed) == 0 || cfg.OAuthCapabilityAccounts[alias].Provider != Provider
	})
	return grants
}

func listingTarget() target {
	return target{listing: true, tool: mcpgateway.Tool{
		Name:        listAccountsTool,
		Description: "List the signed-in accounts you may use: alias, email, the servers each can use and whether its login works or needs signing in again.",
		InputSchema: json.RawMessage(`{"type":"object","properties":{}}`),
		Annotations: json.RawMessage(readOnly),
	}}
}

type accountStatus struct {
	Alias   string   `json:"alias"`
	Email   string   `json:"email"`
	Servers []string `json:"servers"`
	Login   string   `json:"login"`
}

// listAccounts reports the granted accounts. Each login is refreshed now, since a cached access token would hide a
// sign-out for as long as it lasts.
func (g *Gateway) listAccounts(ctx context.Context, principal string) (json.RawMessage, error) {
	cfg := g.config()
	grants := grantedAccounts(cfg, principal)
	if len(grants) == 0 {
		return nil, errors.New("no account is granted")
	}
	matched := make(map[string]account)
	for _, a := range g.accounts(cfg, principal) {
		matched[a.alias] = a
	}
	list := make([]accountStatus, 0, len(grants))
	for _, alias := range slices.Sorted(maps.Keys(grants)) {
		status := accountStatus{Alias: alias, Email: cfg.OAuthCapabilityAccounts[alias].Subject, Servers: []string{}}
		a, found := matched[alias]
		if !found {
			status.Login = "needs signing in: no enabled stored login matches this account"
			list = append(list, status)
			continue
		}
		for _, s := range servers(cfg.RemoteMCP) {
			attachments := s.name == gmailServer && (a.allows(attachmentReadCapability) || a.allows(attachmentDraftCapability))
			if reaches(a.auth, s) && (a.allowsServer(s.name) || attachments) {
				status.Servers = append(status.Servers, s.name)
			}
		}
		g.mu.Lock()
		delete(g.tokens, a.auth.ID)
		g.mu.Unlock()
		switch _, err := g.token(ctx, a.auth); {
		case err == nil:
			status.Login = "working"
		case errors.Is(err, errSignedOut):
			status.Login = "needs signing in again"
		default:
			status.Login = "could not be checked: " + err.Error()
		}
		list = append(list, status)
	}
	out, err := json.Marshal(list)
	if err != nil {
		return nil, err
	}
	return textResult(string(out))
}
