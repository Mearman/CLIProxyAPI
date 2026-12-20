package claudeconnectors

import (
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/oauthcapabilities"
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
	p.grants = oauthcapabilities.ForPrincipal(cfg, principal)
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

	var accounts []accountGrant
	for alias, capabilities := range p.grants {
		account := p.aliases[alias]
		if alias == "" || len(capabilities) == 0 || !oauthcapabilities.Matches(account, auth) {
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

func (a accountGrant) discoversArtifacts() bool {
	return slices.ContainsFunc(a.allowed, func(capability string) bool {
		switch capability {
		case "claude.artifacts.read", "claude.artifacts.edit", "claude.artifacts.create",
			artifactCreateContentCapability, artifactFilesCreateCapability, artifactFilesUpdateCapability, artifactFileCopyCapability,
			artifactAssetsUploadCapability, artifactAssetsCopyCapability, artifactAssetsDeleteCapability,
			artifactDeclarationWriteCapability, artifactInspectCapability,
			artifactCommentReplyCapability, artifactCommentResolveCapability:
			return true
		default:
			return strings.HasPrefix(capability, artifactInspectCapability+"/")
		}
	})
}

func (p *policy) hasArtifactImportSource(destinationAlias, sourceCapability string) bool {
	destination := p.aliases[destinationAlias]
	for alias, capabilities := range p.grants {
		source := p.aliases[alias]
		if alias != destinationAlias && source.Provider == "claude" && source.Subject != "" &&
			(source.Subject != destination.Subject || source.Organization != destination.Organization) &&
			(accountGrant{allowed: capabilities}).allows(sourceCapability) {
			return true
		}
	}
	return false
}

func (a accountGrant) allows(capability string) bool {
	return slices.Contains(a.allowed, capability) ||
		(strings.HasPrefix(capability, "claude.connectors/") && slices.Contains(a.allowed, "claude.connectors")) ||
		(strings.HasPrefix(capability, artifactInspectCapability+"/") && slices.Contains(a.allowed, artifactInspectCapability))
}

func (t target) capability() string {
	if t.accountTool.grant != "" {
		return t.accountTool.grant
	}
	if !t.artifact {
		return "claude.connectors/" + t.connectorID + "/" + t.upstreamName
	}
	if capability := artifactBuiltinCapability(t.upstreamName); capability != "" {
		return capability
	}
	return artifactInspectCapability + "/" + t.upstreamName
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
	if entry.artifact && artifactBuiltinCapability(entry.upstreamName) == "" && !artifactReadOnlyHint(entry.Annotations) {
		return nil, ""
	}
	return g.authorizedTargetAccount(principal, entry)
}

// authorizedTargetAccount checks the credential and grant. Callers that use a
// discovered read-only tool must independently verify its provider annotations.
func (g *Gateway) authorizedTargetAccount(principal string, entry target) (*coreauth.Auth, string) {
	policy := capabilityPolicy(g.config(), principal)
	auth, found := g.manager.GetByID(entry.authID)
	token := tokenOf(auth)
	if policy == nil || !found || token == "" || auth.RegistrationEpoch != entry.epoch ||
		entry.accountLogin != artifactIdentity(auth, token) {
		return nil, ""
	}
	for _, account := range policy.accounts(auth) {
		if account.alias == entry.alias && account.allows(entry.capability()) {
			return auth, token
		}
	}
	return nil, ""
}

func (g *Gateway) accountTarget(principal, requested, capability string) (target, bool) {
	policy := capabilityPolicy(g.config(), principal)
	if policy == nil || policy.legacy || g.manager == nil {
		return target{}, false
	}
	var chosen target
	for alias, capabilities := range policy.grants {
		if alias == "" || (requested != "" && alias != requested) ||
			!slices.Contains(capabilities, capability) {
			continue
		}
		account := policy.aliases[alias]
		auth, found := g.manager.GetByID(account.CredentialID)
		token := tokenOf(auth)
		if !found || token == "" || !oauthcapabilities.Matches(account, auth) {
			continue
		}
		if chosen.alias != "" {
			return target{}, false
		}
		chosen = target{
			authID:       auth.ID,
			epoch:        auth.RegistrationEpoch,
			alias:        alias,
			accountLogin: artifactIdentity(auth, token),
			accountTool:  accountTool{grant: capability},
		}
	}
	return chosen, chosen.alias != ""
}

func accountOriginAllowed(r *http.Request) bool {
	origins := r.Header.Values("Origin")
	if len(origins) == 0 {
		return true
	}
	origin, err := url.Parse(origins[0])
	return len(origins) == 1 && err == nil && origin.User == nil &&
		(origin.Scheme == "http" || origin.Scheme == "https") && strings.EqualFold(origin.Host, r.Host)
}
