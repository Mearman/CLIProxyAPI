package remotemcp

import (
	"maps"
	"slices"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/oauthcapabilities"
)

const (
	attachmentReadCapability  = "mcp.gmail.attachments.read"
	attachmentDraftCapability = "mcp.gmail.attachments.draft"
)

// Capabilities lists the grants of the built-in servers.
func Capabilities() []oauthcapabilities.Capability {
	var out []oauthcapabilities.Capability
	for _, name := range slices.Sorted(maps.Keys(builtinServers())) {
		out = append(out, oauthcapabilities.Capability{
			ID: serverCapability(name), Provider: Provider, Access: oauthcapabilities.AccessDestructive,
			Summary: "Every tool of the " + name + " MCP server",
		})
	}
	return append(out,
		oauthcapabilities.Capability{ID: attachmentReadCapability, Provider: Provider, Access: oauthcapabilities.AccessRead, Summary: "Read Gmail attachment contents"},
		oauthcapabilities.Capability{ID: attachmentDraftCapability, Provider: Provider, Access: oauthcapabilities.AccessWrite, Summary: "Create Gmail drafts with attachments, never sending"},
	)
}

// CapabilityPatterns lists the single-tool grant families.
func CapabilityPatterns() []oauthcapabilities.Pattern {
	var out []oauthcapabilities.Pattern
	for _, name := range slices.Sorted(maps.Keys(builtinServers())) {
		out = append(out, oauthcapabilities.Pattern{
			Prefix: serverCapability(name) + "/", Provider: Provider, Access: oauthcapabilities.AccessDestructive,
			Summary: "One tool of the " + name + " MCP server",
		})
	}
	return out
}
