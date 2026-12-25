package management

import (
	"net/http"
	"sort"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/claudeconnectors"
	codexaccount "github.com/router-for-me/CLIProxyAPI/v8/internal/client/codex/account"
	codexlive "github.com/router-for-me/CLIProxyAPI/v8/internal/client/codex/live"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/oauthcapabilities"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/remotemcp"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// oauthCapabilityAccount is a stored OAuth credential that an oauth-capability-accounts alias can pin.
// It carries the identity the alias must repeat, and never the credential itself.
type oauthCapabilityAccount struct {
	CredentialID string `json:"credential_id"`
	Provider     string `json:"provider"`
	Label        string `json:"label,omitempty"`
	Subject      string `json:"subject"`
	Organization string `json:"organization"`
	Disabled     bool   `json:"disabled"`
}

type oauthCapabilitiesResponse struct {
	Capabilities []oauthcapabilities.Capability `json:"capabilities"`
	Patterns     []oauthcapabilities.Pattern    `json:"patterns"`
	Accounts     []oauthCapabilityAccount       `json:"accounts"`
}

// GetOAuthCapabilities lists what a client can be granted in oauth-capability-grants and the stored OAuth
// credentials that oauth-capability-accounts can pin. The panel uses it so that it never invents a name.
func (h *Handler) GetOAuthCapabilities(c *gin.Context) {
	if h == nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "handler not initialized"})
		return
	}
	capabilities := append(claudeconnectors.Capabilities(), codexaccount.Capabilities()...)
	capabilities = append(capabilities, codexlive.GrantCatalogue()...)
	capabilities = append(capabilities, remotemcp.Capabilities()...)
	sort.Slice(capabilities, func(i, j int) bool { return capabilities[i].ID < capabilities[j].ID })
	response := oauthCapabilitiesResponse{
		Capabilities: capabilities,
		Patterns:     append(claudeconnectors.CapabilityPatterns(), remotemcp.CapabilityPatterns()...),
		Accounts:     []oauthCapabilityAccount{},
	}
	if h.authManager != nil {
		for _, auth := range h.authManager.List() {
			if account, ok := oauthCapabilityAccountOf(auth); ok {
				response.Accounts = append(response.Accounts, account)
			}
		}
	}
	sort.Slice(response.Accounts, func(i, j int) bool {
		if response.Accounts[i].Provider != response.Accounts[j].Provider {
			return response.Accounts[i].Provider < response.Accounts[j].Provider
		}
		return response.Accounts[i].CredentialID < response.Accounts[j].CredentialID
	})
	c.JSON(http.StatusOK, response)
}

// oauthCapabilityAccountOf reports the identity of a stored credential, using the same fields that
// oauthcapabilities.Matches compares. A credential without a complete identity cannot be pinned.
func oauthCapabilityAccountOf(auth *coreauth.Auth) (oauthCapabilityAccount, bool) {
	if auth == nil {
		return oauthCapabilityAccount{}, false
	}
	subjectKey, organizationKey := "", ""
	switch auth.Provider {
	case "claude":
		subjectKey, organizationKey = "account_uuid", "organization_uuid"
	case "codex":
		subjectKey, organizationKey = "email", "account_id"
	case remotemcp.Provider:
		subjectKey, organizationKey = "email", "sub"
	default:
		return oauthCapabilityAccount{}, false
	}
	subject, _ := auth.Metadata[subjectKey].(string)
	organization, _ := auth.Metadata[organizationKey].(string)
	if subject == "" || organization == "" {
		return oauthCapabilityAccount{}, false
	}
	return oauthCapabilityAccount{
		CredentialID: auth.ID, Provider: auth.Provider, Label: auth.Label, Subject: subject, Organization: organization,
		Disabled: auth.Disabled || auth.Status == coreauth.StatusDisabled,
	}, true
}
