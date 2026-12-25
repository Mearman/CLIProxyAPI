// Package oauthcapabilities resolves grants for authenticated proxy clients.
package oauthcapabilities

import (
	"crypto/subtle"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// ForPrincipal returns the capability lists granted to the authenticated client.
func ForPrincipal(cfg *config.SDKConfig, principal string) map[string][]string {
	if cfg == nil || cfg.OAuthCapabilityGrants == nil || principal == "" {
		return nil
	}
	grants := make(map[string][]string)
	for _, grant := range *cfg.OAuthCapabilityGrants {
		if subtle.ConstantTimeCompare([]byte(principal), []byte(grant.ClientKey)) == 1 {
			for alias, capabilities := range grant.Accounts {
				grants[alias] = append(grants[alias], capabilities...)
			}
		}
	}
	return grants
}

// Matches checks that a configured alias still denotes this upstream identity.
func Matches(account config.OAuthCapabilityAccount, auth *coreauth.Auth) bool {
	if auth == nil || auth.Disabled || auth.Status == coreauth.StatusDisabled ||
		account.Provider != auth.Provider || account.CredentialID != auth.ID {
		return false
	}
	subjectKey, organizationKey := "", ""
	switch auth.Provider {
	case "claude":
		subjectKey, organizationKey = "account_uuid", "organization_uuid"
	case "codex":
		subjectKey, organizationKey = "email", "account_id"
	case "mcp-oauth":
		// The email names the account; the OpenID subject catches a reassigned address.
		subjectKey, organizationKey = "email", "sub"
	default:
		return false
	}
	subject, _ := auth.Metadata[subjectKey].(string)
	organization, _ := auth.Metadata[organizationKey].(string)
	return subject != "" && organization != "" && account.Subject == subject && account.Organization == organization
}
