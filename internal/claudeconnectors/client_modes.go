package claudeconnectors

import (
	"context"
	"net/http"

	"github.com/MoeForge/moego/json"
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

// CallArtifactTool runs the Artifacts server tool called name for the account, through the same path as an injected
// tool call: the same grants, argument checks and handling of file uploads. granted is false when the key's grants do
// not cover the tool on that account.
func (g *Gateway) CallArtifactTool(ctx context.Context, principal, alias, name string, arguments map[string]json.RawMessage) (json.RawMessage, bool, error) {
	// The same catalogue an injected tool comes from: already filtered by grant, and cached under the same
	// arguments, so intercepted calls do not make the next request list every connector again.
	for _, entry := range g.tools(ctx, principal) {
		if entry.artifact && entry.alias == alias && entry.upstreamName == name {
			result, err := g.invoke(ctx, principal, entry, arguments)
			return result, true, err
		}
	}
	return nil, false, nil
}
