package auth

import (
	"context"
	"crypto/subtle"
	"strings"
	"time"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
)

// prefixDenied reports whether the client of ctx may not use credentials with prefix. A prefix absent from prefix-client-keys is open to every client; a listed one is open only to its keys, so a request that carries no client key is refused.
func (m *Manager) prefixDenied(ctx context.Context, prefix string) bool {
	prefix = strings.TrimSpace(prefix)
	if m == nil || prefix == "" {
		return false
	}
	cfg, _ := m.runtimeConfig.Load().(*internalconfig.Config)
	if cfg == nil {
		return false
	}
	principal := []byte(coreusage.APIKeyFromContext(ctx))
	restricted := false
	// Configured names are trimmed as a credential's own prefix is, so a stray slash or space cannot leave a prefix open.
	for name, keys := range cfg.PrefixClientKeys {
		if strings.Trim(strings.TrimSpace(name), "/") != prefix {
			continue
		}
		restricted = true
		for _, key := range keys {
			if len(principal) > 0 && subtle.ConstantTimeCompare(principal, []byte(key)) == 1 {
				return false
			}
		}
	}
	return restricted
}

// ClientMayUseModel reports whether the client of ctx may name model, which it may not when the model carries a prefix that is restricted to other client keys.
func (m *Manager) ClientMayUseModel(ctx context.Context, model string) bool {
	prefix, _, found := strings.Cut(strings.TrimSpace(model), "/")
	return !found || !m.prefixDenied(ctx, prefix)
}

// selectionEligibility is the eligibility of one request, including the client key restrictions on prefixed credentials.
func (m *Manager) selectionEligibility(ctx context.Context, opts cliproxyexecutor.Options) authSelectionEligibility {
	eligibility := authSelectionEligibilityForRequest(ctx, opts)
	eligibility.deniesPrefix = func(prefix string) bool { return m.prefixDenied(ctx, prefix) }
	if cfg, _ := m.runtimeConfig.Load().(*internalconfig.Config); cfg != nil && len(cfg.Routing.Reserves) > 0 {
		eligibility.borrow = func(a *Auth, model string) bool {
			policy := cfg.Routing.Reserves[a.Prefix].BorrowPolicy
			if !policy.Enabled || model == "" || strings.Contains(model, "/") {
				return false
			}
			return canBorrow(ctx, policy, m.History.Windows(a.ID, model, time.Now()))
		}
	}
	if providers, restricted := m.clientProviderKeys(ctx); restricted {
		eligibility.providers = providers
	}
	return eligibility
}
