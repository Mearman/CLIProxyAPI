package claudeconnectors

import (
	"context"
	"net/http"
)

// ToolsHeader lets one client turn off the injection of granted tools into its Messages requests. A client that
// registers the connector endpoint as an MCP server already holds the tools, and would otherwise be offered each twice.
const ToolsHeader = "X-Cliproxy-Connector-Tools"

// DeclinesInjectedTools reports whether the request asks for no injected tools.
func DeclinesInjectedTools(header http.Header) bool {
	return header.Get(ToolsHeader) == "off"
}

// InterceptAccount is one granted Claude account as an intercepted client session uses it.
type InterceptAccount struct {
	gateway *Gateway
	grant   accountGrant
	Token   string
	auth    string
}

// InterceptAccount returns the account called alias that the key principal is granted, or false.
func (g *Gateway) InterceptAccount(principal, alias string) (*InterceptAccount, bool) {
	policy := capabilityPolicy(g.config(), principal)
	if g.manager == nil || policy == nil || alias == "" {
		return nil, false
	}
	for _, auth := range g.manager.List() {
		token := tokenOf(auth)
		if token == "" {
			continue
		}
		for _, grant := range policy.accounts(auth) {
			if grant.alias == alias {
				return &InterceptAccount{gateway: g, grant: grant, Token: token, auth: auth.ID}, true
			}
		}
	}
	return nil, false
}

// AllowsArtifactRead reports whether the account grants reading Artifacts.
func (a *InterceptAccount) AllowsArtifactRead() bool { return a.grant.allows("claude.artifacts.read") }

// AllowsArtifactUpload reports whether the account grants sending files into an Artifact.
func (a *InterceptAccount) AllowsArtifactUpload() bool {
	return a.grant.allows(artifactFilesCreateCapability) || a.grant.allows(artifactFilesUpdateCapability) || a.grant.allows(artifactAssetsUploadCapability)
}

// AllowsArtifactTool reports whether the grants cover calling the Artifacts server's tool called name: the
// capability of a write tool, or for any other tool the inspection grant and the server's own read-only hint.
func (a *InterceptAccount) AllowsArtifactTool(ctx context.Context, name string) bool {
	if capability := artifactBuiltinCapability(name); capability != "" {
		return a.grant.allows(capability)
	}
	auth, found := a.gateway.manager.GetByID(a.auth)
	if !found {
		return false
	}
	for _, entry := range a.gateway.accountTools(ctx, auth, a.Token, true, false) {
		if entry.upstreamName == name && artifactReadOnlyHint(entry.Annotations) {
			return a.grant.allows(entry.capability())
		}
	}
	return false
}
