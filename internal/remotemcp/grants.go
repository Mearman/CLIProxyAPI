package remotemcp

import (
	"crypto/subtle"
	"slices"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/oauthcapabilities"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// grant is one account alias a client may use, with the identity the alias stands for.
type grant struct {
	binding config.OAuthCapabilityAccount
	allowed []string
}

// grants returns the client's remote MCP accounts by alias, whether or not a login matches them: those
// oauth-capability-grants names, and every other signed-in account that remote-mcp.signed-in-grants gives the client,
// under its email.
func (g *Gateway) grants(cfg *config.SDKConfig, principal string) map[string]grant {
	if cfg == nil || cfg.RemoteMCP == nil || principal == "" {
		return nil
	}
	out := make(map[string]grant)
	for alias, allowed := range oauthcapabilities.ForPrincipal(cfg, principal) {
		binding := cfg.OAuthCapabilityAccounts[alias]
		if alias != "" && len(allowed) > 0 && binding.Provider == Provider {
			out[alias] = grant{binding: binding, allowed: allowed}
		}
	}
	var everyAccount []string
	for _, entry := range cfg.RemoteMCP.SignedInGrants {
		if subtle.ConstantTimeCompare([]byte(principal), []byte(entry.ClientKey)) == 1 {
			everyAccount = append(everyAccount, entry.Capabilities...)
		}
	}
	if len(everyAccount) == 0 || g.manager == nil {
		return out
	}
	// An account that oauth-capability-accounts names is granted by oauth-capability-grants alone, so that an entry
	// restricting it to one client or to fewer capabilities is not widened here.
	named := make(map[string]bool)
	for _, account := range cfg.OAuthCapabilityAccounts {
		if account.Provider == Provider {
			named[account.CredentialID] = true
		}
	}
	signedIn := g.manager.List()
	slices.SortFunc(signedIn, func(a, b *coreauth.Auth) int { return strings.Compare(a.ID, b.ID) })
	for _, auth := range signedIn {
		if auth.Provider != Provider || named[auth.ID] {
			continue
		}
		binding := config.OAuthCapabilityAccount{Provider: Provider, CredentialID: auth.ID, Subject: metadata(auth, "email"), Organization: metadata(auth, "sub")}
		if !oauthcapabilities.Matches(binding, auth) {
			continue
		}
		alias := binding.Subject
		// The same address signed in to a second authorization server, or an explicit alias spelt like it.
		if _, taken := out[alias]; taken || cfg.OAuthCapabilityAccounts[alias].Provider != "" {
			alias = auth.ID
		}
		out[alias] = grant{binding: binding, allowed: everyAccount}
	}
	return out
}
