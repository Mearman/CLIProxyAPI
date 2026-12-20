package account

import "github.com/router-for-me/CLIProxyAPI/v8/internal/oauthcapabilities"

// Capabilities lists every capability a client can be granted on a Codex account, for the management API.
// Capabilities derives the entries from the operation table, so an operation added there is listed here automatically.
func Capabilities() []oauthcapabilities.Capability {
	seen := make(map[string]bool, len(operations)+1)
	capabilities := make([]oauthcapabilities.Capability, 0, len(operations)+1)
	for _, op := range operations {
		if seen[op.grant] {
			continue
		}
		seen[op.grant] = true
		capabilities = append(capabilities, oauthcapabilities.Capability{
			ID: op.grant, Provider: "codex", Summary: op.description, Access: oauthcapabilities.AccessRead,
		})
	}
	if !seen[hostedReadGrant] {
		capabilities = append(capabilities, oauthcapabilities.Capability{
			ID: hostedReadGrant, Provider: "codex", Access: oauthcapabilities.AccessRead,
			Summary: "Call read-only tools of the account's ChatGPT apps",
		})
	}
	return capabilities
}
