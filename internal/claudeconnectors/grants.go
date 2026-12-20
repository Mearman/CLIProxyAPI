package claudeconnectors

import (
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"slices"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

type policy struct {
	legacy    bool
	artifacts bool
	aliases   map[string]config.OAuthCapabilityAccount
	grants    map[string][]string
}

type accountGrant struct {
	alias   string
	allowed []string
}

func capabilityPolicy(cfg *config.SDKConfig, principal string) *policy {
	if cfg == nil || principal == "" {
		return nil
	}
	matches := func(key string) bool {
		return subtle.ConstantTimeCompare([]byte(principal), []byte(key)) == 1
	}
	p := &policy{artifacts: cfg.ClaudeOAuthConnectors.Artifacts}
	if cfg.OAuthCapabilityGrants == nil {
		if !matches(cfg.ClaudeOAuthConnectors.ClientKey) {
			return nil
		}
		p.legacy = true
		return p
	}
	p.aliases = cfg.OAuthCapabilityAccounts
	p.grants = make(map[string][]string)
	for _, grant := range *cfg.OAuthCapabilityGrants {
		if matches(grant.ClientKey) {
			for alias, capabilities := range grant.Accounts {
				p.grants[alias] = append(p.grants[alias], capabilities...)
			}
		}
	}
	if len(p.grants) == 0 {
		return nil
	}
	return p
}

func (p *policy) accounts(auth *coreauth.Auth) []accountGrant {
	if p.legacy {
		allowed := []string{"claude.connectors"}
		if p.artifacts {
			allowed = append(allowed, "claude.artifacts.read", "claude.artifacts.edit")
		}
		return []accountGrant{{allowed: allowed}}
	}
	subject, _ := auth.Metadata["account_uuid"].(string)
	org, _ := auth.Metadata["organization_uuid"].(string)
	if subject == "" || org == "" {
		return nil
	}
	var accounts []accountGrant
	for alias, capabilities := range p.grants {
		account := p.aliases[alias]
		if alias == "" || len(capabilities) == 0 || account.Provider != auth.Provider ||
			account.CredentialID != auth.ID || account.Subject != subject || account.Organization != org {
			continue
		}
		accounts = append(accounts, accountGrant{alias: alias, allowed: capabilities})
	}
	return accounts
}

func (a accountGrant) discoversConnectors() bool {
	return slices.ContainsFunc(a.allowed, func(capability string) bool {
		return capability == "claude.connectors" || strings.HasPrefix(capability, "claude.connectors/")
	})
}

func (a accountGrant) allows(capability string) bool {
	return slices.Contains(a.allowed, capability) ||
		(strings.HasPrefix(capability, "claude.connectors/") && slices.Contains(a.allowed, "claude.connectors"))
}

func (t target) capability() string {
	if !t.artifact {
		return "claude.connectors/" + t.connectorID + "/" + t.upstreamName
	}
	if t.upstreamName == "edit_version" {
		return "claude.artifacts.edit"
	}
	return "claude.artifacts.read"
}

func (t target) forAlias(alias string) target {
	if alias != "" {
		id := sha256.Sum256([]byte(alias + "\x00" + t.Name))
		t.Name = fmt.Sprintf("mcp__cliproxy__%x_%s", id[:6], toolSlug(t.upstreamName))
		t.Description = fmt.Sprintf("Account %s. %s", alias, t.Description)
		t.alias = alias
	}
	return t
}

func (g *Gateway) authorizedTarget(principal string, entry target) (*coreauth.Auth, string) {
	policy := capabilityPolicy(g.config(), principal)
	auth, found := g.manager.GetByID(entry.authID)
	token := tokenOf(auth)
	if policy == nil || !found || token == "" || auth.RegistrationEpoch != entry.epoch ||
		entry.accountLogin != artifactIdentity(auth, token) || (entry.artifact && !artifactTool(entry.upstreamName)) {
		return nil, ""
	}
	for _, account := range policy.accounts(auth) {
		if account.alias == entry.alias && account.allows(entry.capability()) {
			return auth, token
		}
	}
	return nil, ""
}
