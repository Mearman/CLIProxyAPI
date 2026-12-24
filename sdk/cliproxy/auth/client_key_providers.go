package auth

import (
	"context"
	"crypto/subtle"
	"strings"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/util"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
)

const (
	// AttributeRouteProvider marks a credential whose models are read from its server, and whose cooldown state is this instance's alone.
	AttributeRouteProvider = "route_provider"
	// AttributeConnectTimeoutSeconds is how long opening a connection for this credential may take.
	AttributeConnectTimeoutSeconds = "connect_timeout_seconds"
)

// ClientProviderKeys returns the provider keys the client key is restricted to by client-key-providers, and false for a key that is not restricted. A restricted key with an empty list may use none.
func ClientProviderKeys(cfg *internalconfig.Config, key string) (map[string]bool, bool) {
	if cfg == nil || key == "" {
		return nil, false
	}
	for listed, names := range cfg.ClientKeyProviders {
		if subtle.ConstantTimeCompare([]byte(key), []byte(listed)) != 1 {
			continue
		}
		providers := make(map[string]bool, len(names))
		for _, name := range names {
			providers[util.OpenAICompatibleProviderKey(strings.ToLower(strings.TrimSpace(name)))] = true
		}
		return providers, true
	}
	return nil, false
}

// clientProviderKeys is ClientProviderKeys for the client of ctx.
func (m *Manager) clientProviderKeys(ctx context.Context) (map[string]bool, bool) {
	if m == nil {
		return nil, false
	}
	cfg, _ := m.runtimeConfig.Load().(*internalconfig.Config)
	return ClientProviderKeys(cfg, coreusage.APIKeyFromContext(ctx))
}
