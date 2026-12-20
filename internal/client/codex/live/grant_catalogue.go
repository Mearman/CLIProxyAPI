package live

import "github.com/router-for-me/CLIProxyAPI/v8/internal/oauthcapabilities"

// GrantCatalogue lists the capabilities of the realtime and transcription routes, for the management API.
func GrantCatalogue() []oauthcapabilities.Capability {
	return []oauthcapabilities.Capability{{
		ID: realtimeCapability, Provider: "codex", Access: oauthcapabilities.AccessWrite,
		Summary: "Open realtime voice and transcription sessions on the selected Codex account",
	}}
}
