package live

import (
	"net/http"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/oauthcapabilities"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	coreexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

const (
	realtimeAccountHeader         = "X-CLIProxy-Account"
	realtimeCapability            = "codex.realtime"
	ClientSecretAccountContextKey = "codex-realtime-client-secret-account"
)

type accountScope struct {
	alias   string
	account config.OAuthCapabilityAccount
}

func accountGrantDenied() error {
	return &auth.Error{Code: "realtime_account_denied", Message: "Realtime account is unavailable or not granted", HTTPStatus: http.StatusForbidden}
}

func (h *Handler) resolveAccountScope(c *gin.Context, retained accountScope) (accountScope, error) {
	cfg := h.currentConfig()
	headers := c.Request.Header.Values(realtimeAccountHeader)
	if len(headers) > 1 {
		return accountScope{}, accountGrantDenied()
	}
	requested := strings.TrimSpace(c.GetHeader(realtimeAccountHeader))
	value, hasSecret := c.Get(ClientSecretAccountContextKey)
	if hasSecret {
		fromSecret, _ := value.(accountScope)
		if retained.alias != "" && retained != fromSecret {
			return accountScope{}, accountGrantDenied()
		}
		retained = fromSecret
	}
	if retained.alias != "" {
		if requested != "" && requested != retained.alias {
			return accountScope{}, accountGrantDenied()
		}
		requested = retained.alias
	}
	if cfg == nil || cfg.OAuthCapabilityGrants == nil {
		if requested != "" {
			return accountScope{}, accountGrantDenied()
		}
		return accountScope{}, nil
	}

	if h.authManager == nil || (hasSecret && retained.alias == "") {
		return accountScope{}, accountGrantDenied()
	}

	principal, _ := requestOwner(c)
	var chosen accountScope
	for alias, capabilities := range oauthcapabilities.ForPrincipal(&cfg.SDKConfig, principal) {
		account := cfg.OAuthCapabilityAccounts[alias]
		if alias == "" || (requested != "" && alias != requested) || account.Provider != "codex" ||
			!slices.Contains(capabilities, realtimeCapability) {
			continue
		}
		credential, found := h.authManager.GetByID(account.CredentialID)
		if !found || credential.AuthKind() != auth.AuthKindOAuth || !oauthcapabilities.Matches(account, credential) || chosen.alias != "" {
			return accountScope{}, accountGrantDenied()
		}
		chosen = accountScope{alias: alias, account: account}
	}
	if chosen.alias == "" || (retained.alias != "" && chosen != retained) {
		return accountScope{}, accountGrantDenied()
	}
	return chosen, nil
}

func (s accountScope) pin(options *coreexecutor.Options) {
	if s.alias == "" {
		return
	}
	if options.Metadata == nil {
		options.Metadata = make(map[string]any)
	}
	options.Metadata[coreexecutor.PinnedAuthMetadataKey] = s.account.CredentialID
}

func (s accountScope) allows(credential *auth.Auth) bool {
	return s.alias == "" || (oauthcapabilities.Matches(s.account, credential) && credential.AuthKind() == auth.AuthKindOAuth)
}
